//! A retained disk owns its quota slot until durable publication or verified disposal.
use super::*;
use atomium_protocol::{CandidateSnapshot, RetainedDisk, RetainedDiskRequest};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

pub(super) const TTL_MS: i64 = 24 * 60 * 60 * 1000;
const EXTRACT_TIME: Duration = Duration::from_secs(300);

fn busy() -> RpcErr {
    (-32009, "retained disk busy or unverified".into(), None)
}
pub(super) fn read_journal(dir: &Path) -> Result<Journal> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("lease.json"))?;
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.len() <= 16384
            && m.mode() & 0o077 == 0
            && m.uid() == unsafe { libc::geteuid() },
        "invalid disk lease"
    );
    Ok(serde_json::from_reader(file)?)
}
fn deadline_ms(j: &Journal) -> Option<i64> {
    j.retained_at_ms.map(|at| at.saturating_add(TTL_MS))
}
pub(super) fn stopped(j: &Journal, dir: &Path) -> bool {
    j.disk_matches(dir)
        && j.proof.is_some_and(|p| p.verified(j.generation))
        && j.helper
            .is_none_or(|h| h.gone() && !atomium_runtime::process_group_alive(h.pid.into()))
        && (!j.boot_permitted || j.helper.is_some() && j.xpc.is_some_and(Identity::gone))
        && host::unheld(&dir.join("workspace.ext4"))
}
fn list(state: &DaemonState) -> Result<Vec<RetainedDisk>> {
    let entries: Vec<_> = state.l3.entries.lock().unwrap().values().cloned().collect();
    let mut disks = Vec::new();
    for vm in entries {
        let phase = {
            let inner = vm.inner.lock().unwrap();
            if inner.probe_media {
                continue;
            }
            inner.phase
        };
        if !matches!(
            phase,
            VmPhase::Retained | VmPhase::Extracting | VmPhase::CleanupUnverified
        ) {
            continue;
        }
        let j = match read_journal(&state.runs_dir.join(&vm.id)) {
            Ok(j) => Some(j),
            Err(_) if phase == VmPhase::CleanupUnverified => None,
            Err(e) => {
                if state.l3.get(&vm.id).is_none() {
                    continue;
                }
                return Err(e);
            }
        };
        disks.push(RetainedDisk {
            retained_disk_id: vm.id.clone(),
            run_id: vm.id.clone(),
            workspace_id: j.as_ref().and_then(|j| j.workspace_id.clone()),
            baseline_digest: j.as_ref().and_then(|j| j.baseline_digest.clone()),
            logical_bytes: j
                .as_ref()
                .and_then(|j| j.disk.map(|d| d.2))
                .unwrap_or(1 << 30),
            retained_at_ms: j.as_ref().and_then(|j| j.retained_at_ms),
            expires_at_ms: j.as_ref().and_then(deadline_ms),
            cleanup_unverified: phase == VmPhase::CleanupUnverified,
            extracting: phase == VmPhase::Extracting,
        });
    }
    disks.sort_by(|a, b| a.run_id.cmp(&b.run_id));
    Ok(disks)
}

pub(crate) async fn retained_rpc(
    state: &Arc<DaemonState>,
    method: &str,
    params: Value,
) -> Result<Value, RpcErr> {
    let invalid = || (-32602, "invalid retained disk parameters".into(), None);
    if method == "workspaces.retained_list" {
        if params != json!({}) {
            return Err(invalid());
        }
        return Ok(json!({"disks":list(state).map_err(|_|unavailable())?}));
    }
    let req: RetainedDiskRequest = serde_json::from_value(params).map_err(|_| invalid())?;
    let original = state
        .l3
        .get(&req.retained_disk_id)
        .ok_or_else(|| (-32004, "retained disk not found".into(), None))?;
    if original.inner.lock().unwrap().probe_media {
        return Err((-32004, "retained disk not found".into(), None));
    }
    let rescue = method == "workspaces.rescue";
    if rescue {
        let journal =
            read_journal(&state.runs_dir.join(&original.id)).map_err(|_| unavailable())?;
        if deadline_ms(&journal).is_none_or(|deadline| state.l3.retention_now() >= deadline) {
            resources::start_yellow_gc(state);
            return Err((-32012, "retained workspace extraction expired".into(), None));
        }
    }
    let host = if rescue {
        Some(resources::sample_async(state).await?)
    } else {
        None
    };
    let vm = {
        let _panic = state.panic_gate.try_lock().map_err(|_| busy())?;
        let _gate = state.spawn_gate.lock().await;
        state
            .l3
            .claim_retained(
                &original,
                if rescue {
                    VmPhase::Extracting
                } else {
                    VmPhase::Finalizing
                },
                host,
            )
            .map_err(|error| match error.downcast::<resources::Refusal>() {
                Ok(refusal) => refusal.rpc(),
                Err(_) => busy(),
            })?
    };
    let dir = state.runs_dir.join(&vm.id);
    let j = match read_journal(&dir) {
        Ok(j) => j,
        Err(_) => {
            vm.inner.lock().unwrap().phase = VmPhase::CleanupUnverified;
            vm.done.send_replace(Some(false));
            return Err(unavailable());
        }
    };
    let end = Instant::now()
        + EXTRACT_TIME.min(Duration::from_millis(
            deadline_ms(&j)
                .unwrap_or(0)
                .saturating_sub(state.l3.retention_now())
                .max(0) as u64,
        ));
    let daemon = state.clone();
    if rescue {
        let timed = vm.clone();
        tokio::spawn(async move {
            let mut done = timed.done.subscribe();
            if tokio::time::timeout_at(end.into(), done.wait_for(|v| v.is_some()))
                .await
                .is_err()
            {
                let stop = Instant::now() + Duration::from_secs(4);
                timed.stop(false, stop);
                timed.enforce_stop(stop).await;
            }
        });
    }
    tokio::task::spawn_blocking(move || operate(&daemon, &vm, j, rescue, end))
        .await
        .map_err(|_| unavailable())?
}
fn disk_hash(dir: &Path, j: &Journal, vm: &SandboxInstance) -> Result<String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("workspace.ext4"))?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.len() <= 1 << 30
            && j.disk == Some((m.dev(), m.ino(), m.len())),
        "disk changed"
    );
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 256 << 10];
    loop {
        vm.admit(|| ())?;
        let n = f.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}

pub(super) fn operate(
    state: &Arc<DaemonState>,
    vm: &Arc<SandboxInstance>,
    mut original: Journal,
    rescue: bool,
    end: Instant,
) -> Result<Value, RpcErr> {
    let dir = state.runs_dir.join(&vm.id);
    let mut verified = stopped(&original, &dir);
    let result = (|| -> Result<Option<CandidateSnapshot>> {
        ensure!(verified, "source termination unverified");
        if !rescue {
            return Ok(None);
        }
        ensure!(Instant::now() < end, "retention expired");
        let cfg = state.l3_config().context("missing VM configuration")?;
        let ws_id = original
            .workspace_id
            .as_deref()
            .context("no workspace binding")?;
        let writer = tokio::runtime::Handle::current()
            .block_on(workspace::Writer::reserve(state, vm, ws_id))
            .map_err(|_| anyhow::anyhow!("workspace unavailable"))?;
        let ws = &writer.snapshot;
        ensure!(
            state
                .broker
                .vm_binding_matches(ws_id, &vm.id, &ws.baseline_digest)?,
            "retained binding superseded"
        );
        ensure!(
            Some(&ws.baseline_digest) == original.baseline_digest.as_ref(),
            "baseline changed"
        );
        ensure!(
            state
                .runs
                .get(&vm.id)?
                .is_some_and(|r| r.cleanup_verified && r.status == TaskStatus::Stopped),
            "run cleanup unverified"
        );
        let manifest = original
            .manifest
            .as_deref()
            .context("missing manifest binding")?;
        let disk_gen = original.disk_generation.context("missing disk binding")?;
        let hash = disk_hash(&dir, &original, vm)?;
        original.last_generation = Some(vm.generation);
        let mut j = Journal {
            reservation: Some(vm.reservation),
            generation: vm.generation,
            helper: None,
            xpc: None,
            boot_permitted: false,
            proof: None,
            phase: VmPhase::Extracting,
            original: Some(Box::new(original.clone())),
            ..original.clone()
        };
        j.write(&dir)?;
        let mut backend = None;
        let transfer = (|| -> Result<_> {
            resources::recheck(state, vm)?;
            let media = cfg.prepare_extract(&dir, vm.generation, manifest, disk_gen, || {
                vm.admit(|| ())
                    .map_err(|_| std::io::Error::other("extraction revoked"))
            })?;
            let (helper, spec) = media.transfer_to_lease();
            {
                let _gate = state.spawn_gate.blocking_lock();
                let mut inner = vm.inner.lock().unwrap();
                ensure!(
                    inner.stop.is_none() && inner.phase == VmPhase::Extracting,
                    "extraction revoked"
                );
                let host = L3LinuxVmBackend::spawn(&helper, vm.clone(), state.clone())?;
                inner.helper = host.identity.map(|id| (id, host.child.clone()));
                backend = Some(host);
            }
            let host = backend.as_mut().unwrap();
            j.helper = Some(host.identity.context("missing helper identity")?);
            j.boot_permitted = true;
            j.write(&dir)?;
            host.boot_ready(vm, spec, end, |h| {
                h.xpc = host::observe_xpc(&dir.join("workspace.ext4"));
                j.xpc = h.xpc;
                j.write(&dir)
            })?;
            host.mount_extract(vm, disk_gen, end)?;
            if original.probe_media {
                host.verify_extract_policy(vm, end)?;
            }
            workspace::receive(state, vm, ws, host, end)
        })();
        let stop_end = vm
            .inner
            .lock()
            .unwrap()
            .stop
            .map(|s| s.1)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(4));
        let proof = backend
            .as_mut()
            .map_or(Termination::new(vm.generation, true, true), |h| {
                h.stop(stop_end, &dir.join("workspace.ext4"), true)
            });
        #[cfg(all(test, target_os = "macos"))]
        if proof.verified(vm.generation) {
            if let (Some(host), Some(canary)) = (
                &mut backend,
                state.l3.hooks.canaries.lock().unwrap().as_ref(),
            ) {
                host.check_output(canary);
            }
        }
        j.proof = Some(proof);
        verified = proof.verified(vm.generation)
            && original.disk_matches(&dir)
            && host::unheld(&dir.join("workspace.ext4"));
        if !verified {
            j.phase = VmPhase::CleanupUnverified;
            j.write(&dir)?;
            anyhow::bail!("extractor termination unverified");
        }
        // Once both witnesses are durable, restart can safely return to the retained source.
        j.write(&dir)?;
        let mut pending = transfer?;
        ensure!(
            disk_hash(&dir, &original, vm)? == hash,
            "source disk changed"
        );
        ensure!(Instant::now() < end, "extraction expired");
        pending.prepared.snapshot.crash_consistent_only = true;
        pending.prepared.snapshot.retained_disk_id = Some(vm.id.clone());
        pending.prepared.snapshot.source_disk_sha256 = Some(hash);
        Ok(Some(workspace::publish(state, vm, pending, true)?))
    })();
    let expired = deadline_ms(&original).is_some_and(|ms| state.l3.retention_now() >= ms);
    let remove = verified && (result.is_ok() || expired);
    let cleaned = if verified {
        clean(&dir, &mut original, !remove).is_ok()
    } else {
        false
    };
    if !cleaned {
        vm.inner.lock().unwrap().phase = VmPhase::CleanupUnverified;
    } else if remove {
        state.l3.release(vm);
    } else {
        vm.inner.lock().unwrap().phase = VmPhase::Retained;
    }
    vm.done.send_replace(Some(cleaned));
    if !cleaned {
        return Err(busy());
    }
    match result {
        Ok(Some(c)) => Ok(json!(c)),
        Ok(None) => Ok(json!({"discarded":true})),
        Err(_) => Err((-32012, "retained workspace extraction refused".into(), None)),
    }
}

pub(crate) async fn reap_expired(state: &Arc<DaemonState>) {
    let Ok(disks) = list(state) else {
        tracing::error!("retained_disk_inventory_failed");
        return;
    };
    for disk in disks {
        if disk.cleanup_unverified
            || disk
                .expires_at_ms
                .is_none_or(|end| state.l3.retention_now() < end)
        {
            continue;
        }
        if disk.extracting {
            let end = Instant::now() + Duration::from_secs(4);
            let vm = {
                let _gate = state.spawn_gate.lock().await;
                let Some(vm) = state.l3.get(&disk.retained_disk_id) else {
                    continue;
                };
                if vm.inner.lock().unwrap().phase != VmPhase::Extracting {
                    continue;
                }
                vm.stop(false, end);
                vm
            };
            if !vm.enforce_stop(end).await {
                tracing::error!("retained_disk_expiry_stop_unverified");
            }
        } else if retained_rpc(
            state,
            "workspaces.retained_discard",
            json!({"retained_disk_id":disk.retained_disk_id}),
        )
        .await
        .is_err()
        {
            tracing::error!("retained_disk_expiry_cleanup_failed");
        }
    }
}
pub(super) async fn collect_resources(state: &Arc<DaemonState>) {
    if state
        .l3
        .resource_gc_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    struct Collection(Arc<DaemonState>);
    impl Drop for Collection {
        fn drop(&mut self) {
            self.0.l3.resource_gc_running.store(false, Ordering::SeqCst);
        }
    }
    let collection = Collection(state.clone());
    reap_expired(state).await;
    // A cancelled await leaves spawn_blocking running. Keep the flag until
    // that worker actually returns or unwinds.
    match tokio::task::spawn_blocking(move || {
        let guard = collection;
        guard.0.broker.collect_storage()
    })
    .await
    {
        Ok(Ok(_)) => tracing::debug!("resource collection completed"),
        _ => tracing::error!("resource collection failed"),
    }
}

pub(crate) fn start_reaper(state: &Arc<DaemonState>) {
    let weak = Arc::downgrade(state);
    tokio::spawn(async move {
        loop {
            let Some(state) = weak.upgrade() else {
                break;
            };
            collect_resources(&state).await;
            drop(state);
            tokio::time::sleep(Duration::from_secs(10 * 60)).await;
        }
    });
}
