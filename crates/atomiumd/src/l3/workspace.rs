use super::*;
use crate::redact::{RetainedGuard, SecretRedactor};
use atomium_core::{broker::PreparedCandidate, LeaseMode, LeaseRequest};
use atomium_protocol::{
    CandidateFreezeRequest, CandidateSnapshot, CandidateStatus, WorkspaceImportLimits,
    WorkspaceSnapshot,
};

pub(super) struct Writer {
    state: Arc<DaemonState>,
    run_id: String,
    pub snapshot: WorkspaceSnapshot,
}
impl Writer {
    pub async fn acquire(
        state: &Arc<DaemonState>,
        vm: &SandboxInstance,
        id: &str,
    ) -> Result<Self, RpcErr> {
        let writer = Self::reserve(state, vm, id).await?;
        state
            .broker
            .bind_vm_workspace(&writer.snapshot, &vm.id, &fingerprints(state, &vm.id))
            .map_err(|_| unavailable())?;
        vm.inner.lock().unwrap().workspace_id = Some(id.into());
        Ok(writer)
    }

    pub async fn reserve(
        state: &Arc<DaemonState>,
        vm: &SandboxInstance,
        id: &str,
    ) -> Result<Self, RpcErr> {
        let _guard = state.broker_lock.lock().await;
        let snapshot = state
            .broker
            .get_workspace(id)
            .map_err(|_| unavailable())?
            .ok_or_else(|| (-32004, "workspace not found".into(), None))?;
        state
            .leases
            .acquire_all(
                &vm.id,
                vec![LeaseRequest {
                    resource_key: format!("workspace:{id}"),
                    mode: LeaseMode::Exclusive,
                }],
                i64::MAX / 4,
            )
            .map_err(|_| (-32009, "workspace busy".into(), None))?;
        Ok(Self {
            state: state.clone(),
            run_id: vm.id.clone(),
            snapshot,
        })
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        if self.state.leases.release_all(&self.run_id).is_err() {
            tracing::error!("workspace_lease_release_failed");
        }
    }
}
fn binding(state: &DaemonState, vm: &SandboxInstance, ws_id: &str, baseline: &str) -> Result<()> {
    ensure!(!vm.revoked(), "generation revoked");
    let ws = state
        .broker
        .get_workspace(ws_id)?
        .context("workspace missing")?;
    ensure!(ws.baseline_digest == baseline, "baseline changed");
    let key = format!("workspace:{ws_id}");
    let leases = state.leases.list_active_leases()?;
    let writer = leases.iter().find(|l| l.resource_key == key);
    ensure!(
        writer.is_some_and(|l| l.run_id == vm.id),
        "workspace writer changed"
    );
    Ok(())
}

fn known(state: &DaemonState) -> SecretRedactor {
    let mut redactor = state
        .portals
        .upstream_credentials
        .lock()
        .expect("credential registry")
        .clone();
    redactor.extend_known_credentials(
        &state
            .l3
            .known_credentials
            .lock()
            .expect("workspace credential guard"),
    );
    redactor
}
pub(super) fn fingerprints(state: &DaemonState, id: &str) -> String {
    serde_json::to_string(&known(state).fingerprints(id)).expect("digest serialization")
}
pub(super) struct Staged {
    pub prepared: PreparedCandidate,
    redactor: SecretRedactor,
}
pub(super) fn receive(
    state: &DaemonState,
    vm: &SandboxInstance,
    ws: &WorkspaceSnapshot,
    host: &mut L3LinuxVmBackend,
    end: Instant,
) -> Result<Staged> {
    let limits = {
        let _guard = state.broker_lock.blocking_lock();
        binding(state, vm, &ws.workspace_id, &ws.baseline_digest)?;
        vm.inner.lock().unwrap().freeze.clone().unwrap_or_default()
    };
    let staging = state.broker.stream_staging()?;
    let limits = WorkspaceImportLimits {
        max_files: limits.max_files.min(4096),
        max_file_bytes: limits.max_file_bytes.min(16 << 20),
        max_total_bytes: limits.max_total_bytes.min(64 << 20),
    };
    let stream_limits = atomium_vm_proto::workspace::Limits::new(
        limits.max_files,
        limits.max_file_bytes,
        limits.max_total_bytes,
    );
    let redactor = known(state);
    let stored = state.broker.vm_credential_guard(&ws.workspace_id, &vm.id)?;
    let history = RetainedGuard::new(&vm.id, serde_json::from_str(&stored)?, &redactor);
    use std::os::unix::ffi::OsStrExt;
    let home = std::env::var_os("HOME");
    let home_bytes = home.as_deref().map_or(&[][..], |p| p.as_bytes());
    let mut accounts: Vec<Vec<u8>> = ["USER", "LOGNAME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|p| p.as_bytes().to_vec())
        .collect();
    if let Some(account) = home.as_deref().and_then(|p| Path::new(p).file_name()) {
        accounts.push(account.as_bytes().to_vec());
    }
    accounts.retain(|account| !account.is_empty());
    accounts.sort();
    accounts.dedup();
    let rejects = |bytes: &[u8]| {
        host_identity_rejected(bytes, home_bytes, &accounts)
            || redactor.contains_known_credential(bytes)
            || history.rejects(bytes, || vm.revoked() || Instant::now() >= end)
    };
    host.export(vm, staging.path(), stream_limits, end, rejects)?;
    let prepared =
        state
            .broker
            .prepare_stream_candidate(ws, staging.path(), vm.id.clone(), limits)?;
    let diff = &prepared.snapshot.diff;
    ensure!(
        !rejects(diff.unified_diff.as_bytes())
            && !diff
                .entries
                .iter()
                .any(|entry| rejects(entry.relative_path.as_bytes())
                    || entry
                        .unified_diff
                        .as_ref()
                        .is_some_and(|s| rejects(s.as_bytes()))),
        "credential excluded from review"
    );
    Ok(Staged { prepared, redactor })
}

pub(super) fn publish(
    state: &DaemonState,
    vm: &SandboxInstance,
    staged: Staged,
    extraction: bool,
) -> Result<CandidateSnapshot> {
    let _guard = state.broker_lock.blocking_lock();
    let pending = staged.prepared;
    ensure!(
        known(state).same_credentials(&staged.redactor),
        "credential guard changed"
    );
    binding(
        state,
        vm,
        &pending.snapshot.workspace_id,
        &pending.snapshot.baseline_digest,
    )?;
    let mut inner = vm.inner.lock().unwrap();
    ensure!(
        inner.stop.is_none() && (extraction || !state.panic_latched.load(Ordering::SeqCst)),
        "generation revoked"
    );
    let candidate = state.broker.publish_stream(pending)?;
    inner.phase = VmPhase::Finalizing;
    Ok(candidate)
}

pub(crate) async fn freeze_l3(
    state: &DaemonState,
    req: &CandidateFreezeRequest,
) -> Result<CandidateSnapshot, RpcErr> {
    let vm = {
        let _guard = state.broker_lock.lock().await;
        let entries = state.l3.entries.lock().unwrap();
        let active = entries.values().find(|vm| {
            let inner = vm.inner.lock().unwrap();
            inner.workspace_id.as_deref() == Some(&req.workspace_id)
                && matches!(inner.phase, VmPhase::Running | VmPhase::Preparing)
        });
        if let Some(vm) = active {
            let mut inner = vm.inner.lock().unwrap();
            if inner.phase != VmPhase::Running
                || inner.stop.is_some()
                || inner.freeze.is_some()
                || req.run_id.as_ref().is_some_and(|r| r != &vm.id)
            {
                return Err((-32009, "workspace busy".into(), None));
            }
            inner.freeze = Some(req.limits.clone().unwrap_or_default());
        }
        active.cloned()
    };
    if let Some(vm) = vm {
        if !vm.wait(Instant::now() + Duration::from_secs(310)).await {
            return Err(unavailable());
        }
    }
    let _guard = state.broker_lock.lock().await;
    let run = state
        .broker
        .vm_workspace_run(&req.workspace_id)
        .map_err(|_| unavailable())?
        .filter(|run| req.run_id.as_ref().is_none_or(|requested| requested == run))
        .ok_or_else(|| (-32011, "workspace generation superseded".into(), None))?;
    let list = state
        .broker
        .list_candidates(Some(&req.workspace_id))
        .map_err(|_| unavailable())?;
    let candidate = list
        .into_iter()
        .find(|c| {
            c.status == CandidateStatus::Frozen
                && !c.crash_consistent_only
                && c.run_id.as_deref() == Some(run.as_str())
        })
        .ok_or_else(|| (-32011, "no verified normal freeze".into(), None))?;
    if req.limits.as_ref().is_some_and(|l| {
        candidate.file_count > l.max_files
            || candidate.total_bytes > l.max_total_bytes
            || candidate
                .files
                .iter()
                .any(|f| f.size_bytes > l.max_file_bytes)
    }) {
        return Err((-32012, "workspace limit exceeded".into(), None));
    }
    Ok(candidate)
}

fn host_identity_rejected(bytes: &[u8], home: &[u8], accounts: &[Vec<u8>]) -> bool {
    if !home.is_empty() && bytes.windows(home.len()).any(|part| part == home) {
        return true;
    }
    let text = std::str::from_utf8(bytes).ok().filter(|text| {
        !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    });
    accounts
        .iter()
        .filter(|account| !account.is_empty())
        .any(|account| {
            bytes
                .windows(account.len())
                .enumerate()
                .any(|(offset, part)| {
                    if part != account {
                        return false;
                    }
                    // Long account identifiers remain identifying inside larger strings
                    // and binary metadata. Short names require textual or path context.
                    if account.len() >= 8 {
                        return true;
                    }
                    let end = offset + account.len();
                    if let Some(text) = text {
                        if text.is_char_boundary(offset) && text.is_char_boundary(end) {
                            let account_char =
                                |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
                            return text[..offset]
                                .chars()
                                .next_back()
                                .is_none_or(|c| !account_char(c))
                                && text[end..].chars().next().is_none_or(|c| !account_char(c));
                        }
                    }
                    offset > 0
                        && bytes[offset - 1] == b'/'
                        && (end == bytes.len() || matches!(bytes[end], b'/' | 0))
                })
        })
}

#[cfg(test)]
mod host_identity_tests {
    use super::*;

    #[test]
    fn identity_in_stream_paths_or_contents_is_rejected_before_file_creation() {
        use std::{fs, io::Cursor, os::unix::fs::DirBuilderExt};
        let root = std::env::temp_dir().join(format!("stream-identity-{}", uuid::Uuid::now_v7()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let source = root.join("source");
        fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
        let home = b"/synthetic/homes/synthetic-account";
        let accounts = vec![b"synthetic-account".to_vec()];
        for (index, (name, contents)) in [
            ("synthetic-account-entry", b"ordinary".as_slice()),
            ("entry", home.as_slice()),
            ("entry", b"\0\xffsynthetic-account\x80".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let file = source.join(name);
            fs::write(&file, contents).unwrap();
            let mut stream = Vec::new();
            atomium_vm_proto::workspace::encode_from(&mut stream, &source).unwrap();
            let dest = root.join(format!("decoded-{index}"));
            fs::DirBuilder::new().mode(0o700).create(&dest).unwrap();
            let error = atomium_vm_proto::workspace::decode_checked(
                &mut Cursor::new(stream),
                &dest,
                Default::default(),
                |bytes| host_identity_rejected(bytes, home, &accounts),
            )
            .unwrap_err();
            assert!(
                fs::read_dir(&dest).unwrap().next().is_none(),
                "rejected stream file was written"
            );
            assert!(
                !error
                    .to_string()
                    .as_bytes()
                    .windows(accounts[0].len())
                    .any(|part| part == accounts[0]),
                "identity reached diagnostic"
            );
            fs::remove_file(file).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn synthetic_home_and_account_bytes_are_rejected_without_binary_short_name_collisions() {
        let account = b"synthetic-account".to_vec();
        let home = b"/synthetic/homes/synthetic-account";
        let accounts = vec![account];
        for input in [
            home.as_slice(),
            b"output/synthetic-account-suffix",
            b"prefixsynthetic-accountsuffix",
            b"\0\xffsynthetic-account\x80",
            b"+++ b/synthetic-account/file\n",
        ] {
            assert!(
                host_identity_rejected(input, home, &accounts),
                "identity bytes accepted"
            );
        }
        let short = vec![b"ab".to_vec()];
        for input in [
            b"user=ab\n".as_slice(),
            b"folder/ab/file",
            b"\0\xff/ab/\x80",
        ] {
            assert!(
                host_identity_rejected(input, home, &short),
                "short account context accepted"
            );
        }
        for input in [
            b"table\n".as_slice(),
            b"\0\xffab\x80",
            b"stable/abc/file",
            b"binary unrelated",
        ] {
            assert!(
                !host_identity_rejected(input, home, &short),
                "unrelated bytes rejected"
            );
        }
        assert!(host_identity_rejected(
            b"\0/synthetic/homes/synthetic-account\xff",
            home,
            &short
        ));
    }
}
