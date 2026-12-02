use atomium_core::BrokerError;
use atomium_protocol::{
    ApprovalCreateRequest, ApprovalRequest, ApprovalResolveRequest, CandidateFreezeRequest,
    CandidateSnapshot, CandidateStatus, TaskEventPayload, TaskStatus, WorkspaceImportRequest,
    WorkspaceSnapshot,
};
use std::fs;
use std::path::{Path, PathBuf};

use crate::rpc::RpcErr;
use crate::state::{now_ms, DaemonState};

pub(crate) fn broker_err_to_rpc(err: BrokerError) -> RpcErr {
    let code = err.rpc_code();
    let msg = atomium_core::private_paths::display_text(&err.to_string());
    let data = match &err {
        BrokerError::BaselineConflict {
            expected_baseline_digest,
            actual_target_digest,
            drifted_paths,
            ..
        } => Some(serde_json::json!({
            "kind": "baseline_conflict",
            "expected_baseline_digest": expected_baseline_digest,
            "actual_target_digest": actual_target_digest,
            "drifted_paths": drifted_paths,
        })),
        BrokerError::ReservedPath(_) => Some(serde_json::json!({"kind": "reserved_path"})),
        BrokerError::CaseFoldCollision(_) => {
            Some(serde_json::json!({"kind": "case_fold_collision"}))
        }
        BrokerError::CaseOnlyRename(_) => {
            Some(serde_json::json!({"kind": "case_only_rename_unsupported"}))
        }
        _ => None,
    };
    (code, msg, data)
}

pub(crate) async fn handle_workspaces_import(
    state: &DaemonState,
    req: WorkspaceImportRequest,
) -> std::result::Result<WorkspaceSnapshot, RpcErr> {
    let _guard = state.broker_lock.lock().await;
    if let Some(id) = &req.workspace_id {
        let key = format!("workspace:{id}");
        if state
            .leases
            .list_active_leases()
            .map_err(|_| (-32000, "lease check failed".into(), None))?
            .iter()
            .any(|l| l.resource_key == key)
        {
            return Err((-32009, "workspace busy".into(), None));
        }
    }
    state
        .broker
        .import_and_record(Path::new(&req.source_dir), req.workspace_id, req.limits)
        .map_err(broker_err_to_rpc)
}

pub(crate) fn handle_workspaces_list(
    state: &DaemonState,
) -> std::result::Result<Vec<WorkspaceSnapshot>, RpcErr> {
    state
        .broker
        .list_workspaces()
        .map_err(|e| (e.rpc_code(), e.to_string(), None))
}

pub(crate) fn handle_workspaces_get(
    state: &DaemonState,
    ws_id: &str,
) -> std::result::Result<WorkspaceSnapshot, RpcErr> {
    state
        .broker
        .get_workspace(ws_id)
        .map_err(|e| (e.rpc_code(), e.to_string(), None))?
        .ok_or_else(|| (-32004, format!("workspace_id not found: {ws_id}"), None))
}

pub(crate) async fn handle_candidates_freeze(
    state: &DaemonState,
    req: CandidateFreezeRequest,
) -> std::result::Result<CandidateSnapshot, RpcErr> {
    if (state.l3_config().is_some()
        && state
            .broker
            .vm_workspace_run(&req.workspace_id)
            .map_err(|_| (-32000, "workspace generation unavailable".into(), None))?
            .is_some())
        || req
            .run_id
            .as_deref()
            .is_some_and(|id| id.starts_with("l3-"))
    {
        return crate::l3::freeze_l3(state, &req).await;
    }
    let _broker_guard = state.broker_lock.lock().await;
    let workspace = state
        .broker
        .get_workspace(&req.workspace_id)
        .map_err(broker_err_to_rpc)?
        .ok_or_else(|| {
            (
                -32004,
                format!("workspace_id not found: {}", req.workspace_id),
                None,
            )
        })?;

    let target_working = PathBuf::from(&workspace.working_dir);
    let canon_working =
        fs::canonicalize(&target_working).unwrap_or_else(|_| target_working.clone());

    let workspace_key = format!("workspace:{}", req.workspace_id);
    if state
        .leases
        .list_active_leases()
        .map_err(|e| (-32000, e.to_string(), None))?
        .iter()
        .any(|lease| lease.resource_key == workspace_key)
    {
        return Err((
            -32009,
            "workspace_busy: workspace writer lease is held".into(),
            None,
        ));
    }

    // Refuse to freeze while any active writer run is running on this run_id or overlapping workspace.
    {
        let active = state.active_runs.lock().await;
        if let Some(rid) = &req.run_id {
            if active.contains_key(rid) {
                return Err((
                    -32009,
                    format!(
                        "workspace_busy: run {rid} is still active; wait or cancel before freezing"
                    ),
                    None,
                ));
            }
        }
        for (active_run_id, ctrl) in active.iter() {
            if ctrl.workspace_dir == canon_working
                || ctrl.workspace_dir.starts_with(&canon_working)
                || canon_working.starts_with(&ctrl.workspace_dir)
            {
                return Err((
                    -32009,
                    format!(
                        "workspace_busy: active run {active_run_id} is still writing to workspace {}",
                        canon_working.display()
                    ),
                    None,
                ));
            }
        }
    }

    let (candidate, invalidated_ids) = state
        .broker
        .freeze_candidate(&req.workspace_id, None, req.run_id, req.limits)
        .map_err(broker_err_to_rpc)?;

    // Invalidate any pending approvals bound to superseded candidates immediately.
    if let Ok(removed) = state.approvals.remove_by_candidate_ids(&invalidated_ids) {
        for appr in removed {
            let _ = state.emit_event(
                &appr.run_id,
                &TaskEventPayload::ApprovalResolved {
                    approval_id: appr.approval_id,
                    approved: false,
                },
            );
        }
    }

    Ok(candidate)
}

pub(crate) fn handle_candidates_list(
    state: &DaemonState,
    ws_id: Option<&str>,
) -> std::result::Result<Vec<CandidateSnapshot>, RpcErr> {
    state
        .broker
        .list_candidates(ws_id)
        .map_err(|e| (e.rpc_code(), e.to_string(), None))
}

pub(crate) fn handle_candidates_get(
    state: &DaemonState,
    candidate_id: Option<&str>,
    candidate_digest: Option<&str>,
) -> std::result::Result<CandidateSnapshot, RpcErr> {
    match (candidate_id, candidate_digest) {
        (Some(cid), Some(digest)) => match state.broker.get_candidate(cid) {
            Ok(Some(snap)) if snap.candidate_digest == digest => Ok(snap),
            Ok(Some(_)) => Err((
                -32001,
                format!("candidate {cid} does not match candidate_digest {digest}"),
                None,
            )),
            Ok(None) => Err((-32004, format!("candidate_id not found: {cid}"), None)),
            Err(e) => Err((e.rpc_code(), e.to_string(), None)),
        },
        (Some(cid), None) => match state.broker.get_candidate(cid) {
            Ok(Some(snap)) => Ok(snap),
            Ok(None) => Err((-32004, format!("candidate_id not found: {cid}"), None)),
            Err(e) => Err((e.rpc_code(), e.to_string(), None)),
        },
        (None, Some(digest)) => match state.broker.get_candidate_by_digest(digest) {
            Ok(Some(snap)) => Ok(snap),
            Ok(None) => Err((
                -32004,
                format!("candidate_digest not found: {digest}"),
                None,
            )),
            Err(e) => Err((e.rpc_code(), e.to_string(), None)),
        },
        (None, None) => Err((
            -32602,
            "candidate_id or candidate_digest is required".into(),
            None,
        )),
    }
}

fn check_exportable_run(
    state: &DaemonState,
    c: &CandidateSnapshot,
    run_id: &str,
) -> Result<(), RpcErr> {
    let blocked = || (-32011, "run is not exportable".into(), None);
    let run = state.runs.get(run_id).map_err(|_| blocked())?;
    if run_id.starts_with("l3-")
        && (run.is_none()
            || !state
                .broker
                .vm_binding_matches(&c.workspace_id, run_id, &c.baseline_digest)
                .map_err(|_| blocked())?)
    {
        return Err(blocked());
    }
    if c.crash_consistent_only {
        let r = run.ok_or_else(blocked)?;
        let hash = c.source_disk_sha256.as_deref().unwrap_or_default();
        if c.run_id.as_deref() != Some(run_id)
            || c.retained_disk_id.as_deref() != Some(run_id)
            || hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            || !r.cleanup_verified
            || r.status != TaskStatus::Stopped
        {
            return Err(blocked());
        }
    } else if run.is_some_and(|r| {
        matches!(
            r.status,
            TaskStatus::Revoking
                | TaskStatus::Stopping
                | TaskStatus::Interrupted
                | TaskStatus::CleanupUnverified
                | TaskStatus::Blocked
        ) || r.status == TaskStatus::Stopped && (r.exit_code.is_none() || r.reason.is_some())
            || run_id.starts_with("l3-") && !r.cleanup_verified
    }) {
        return Err(blocked());
    }
    Ok(())
}

pub(crate) async fn handle_approvals_request(
    state: &DaemonState,
    req: ApprovalCreateRequest,
) -> std::result::Result<ApprovalRequest, RpcErr> {
    let _broker_guard = state.broker_lock.lock().await;
    let candidate = state
        .broker
        .get_candidate(&req.candidate_id)
        .map_err(broker_err_to_rpc)?
        .ok_or_else(|| {
            (
                -32004,
                format!("candidate_id not found: {}", req.candidate_id),
                None,
            )
        })?;

    if candidate.status != CandidateStatus::Frozen {
        return Err((
            -32011,
            format!(
                "candidate {} is not frozen (status={:?})",
                candidate.candidate_id, candidate.status
            ),
            None,
        ));
    }

    if candidate.candidate_digest != req.candidate_digest {
        return Err((
            -32001,
            format!(
                "candidate_digest mismatch: requested {}, stored {}",
                req.candidate_digest, candidate.candidate_digest
            ),
            None,
        ));
    }

    let workspace = state
        .broker
        .get_workspace(&candidate.workspace_id)
        .map_err(broker_err_to_rpc)?
        .ok_or_else(|| {
            (
                -32004,
                format!("workspace_id not found: {}", candidate.workspace_id),
                None,
            )
        })?;

    if candidate
        .run_id
        .as_ref()
        .zip(req.run_id.as_ref())
        .is_some_and(|(bound, requested)| bound != requested)
    {
        return Err((-32011, "candidate run binding mismatch".into(), None));
    }
    let run_id = candidate
        .run_id
        .clone()
        .or(req.run_id)
        .unwrap_or_else(|| format!("ws-{}", candidate.workspace_id));
    check_exportable_run(state, &candidate, &run_id)?;
    let action_kind = req.action_kind.unwrap_or_else(|| "export_patch".into());
    if action_kind == "export_patch" {
        state
            .broker
            .validate_export_plan(&candidate, &workspace)
            .map_err(broker_err_to_rpc)?;
    }
    let target_dir = workspace.source_dir.clone();
    let summary = req.summary.unwrap_or_else(|| {
        format!(
            "Export candidate {} (+{} ~{} -{}) for workspace {}",
            candidate.candidate_id,
            candidate.diff.added_files,
            candidate.diff.modified_files,
            candidate.diff.deleted_files,
            workspace.workspace_id
        )
    });

    let summary = atomium_core::private_paths::display_text(&summary);
    let summary = if candidate.crash_consistent_only {
        format!("Crash-consistent recovery. Review for incomplete writes. {summary}")
    } else {
        summary
    };
    let approval = ApprovalRequest {
        approval_id: format!("appr-{}", uuid::Uuid::now_v7()),
        run_id: run_id.clone(),
        action_kind,
        candidate_digest: candidate.candidate_digest.clone(),
        candidate_id: Some(candidate.candidate_id.clone()),
        baseline_digest: Some(candidate.baseline_digest.clone()),
        patch_digest: Some(candidate.patch_digest.clone()),
        target_dir: Some(target_dir),
        summary,
        created_at_ms: now_ms(),
    };

    state
        .approvals
        .insert(&approval)
        .map_err(|e| (-32000, e.to_string(), None))?;

    let _ = state.emit_event(
        &run_id,
        &TaskEventPayload::ApprovalRequested {
            request: approval.clone(),
        },
    );

    Ok(approval)
}

pub(crate) fn handle_approvals_list(state: &DaemonState) -> anyhow::Result<Vec<ApprovalRequest>> {
    state.approvals.list()
}

pub(crate) async fn handle_approvals_resolve(
    state: &DaemonState,
    req: ApprovalResolveRequest,
) -> std::result::Result<serde_json::Value, RpcErr> {
    let _broker_guard = state.broker_lock.lock().await;
    let pending = state
        .approvals
        .get(&req.approval_id)
        .map_err(|e| (-32000, e.to_string(), None))?
        .ok_or_else(|| (-32004, "approval_id not found".into(), None))?;

    if pending.candidate_digest != req.candidate_digest {
        return Err((-32001, "approval candidate_digest mismatch".into(), None));
    }
    if let (Some(expected), Some(supplied)) = (&pending.baseline_digest, &req.baseline_digest) {
        if expected != supplied {
            return Err((-32001, "approval baseline_digest mismatch".into(), None));
        }
    }
    if let (Some(expected), Some(supplied)) = (&pending.patch_digest, &req.patch_digest) {
        if expected != supplied {
            return Err((-32001, "approval patch_digest mismatch".into(), None));
        }
    }

    if pending.action_kind == "export_patch" && req.approved {
        let cid = pending.candidate_id.as_deref().ok_or_else(|| {
            (
                -32602,
                "export_patch approval is missing candidate_id binding".into(),
                None,
            )
        })?;
        let candidate = state
            .broker
            .get_candidate(cid)
            .map_err(broker_err_to_rpc)?
            .ok_or_else(|| (-32004, format!("candidate_id not found: {cid}"), None))?;
        check_exportable_run(state, &candidate, &pending.run_id)?;
        if candidate.crash_consistent_only
            && (req.baseline_digest.as_ref() != Some(&candidate.baseline_digest)
                || req.patch_digest.as_ref() != Some(&candidate.patch_digest))
        {
            return Err((
                -32001,
                "rescued candidate requires all review digests".into(),
                None,
            ));
        }
        let target_dir = match &pending.target_dir {
            Some(dir) => atomium_core::private_paths::expand_path(dir),
            None => {
                let ws = state
                    .broker
                    .get_workspace(&candidate.workspace_id)
                    .map_err(broker_err_to_rpc)?
                    .ok_or_else(|| {
                        (
                            -32004,
                            format!("workspace_id not found: {}", candidate.workspace_id),
                            None,
                        )
                    })?;
                PathBuf::from(ws.source_dir)
            }
        };

        let export_result = state
            .broker
            .verify_and_export_candidate(
                &pending.approval_id,
                cid,
                &pending.candidate_digest,
                pending.baseline_digest.as_deref(),
                pending.patch_digest.as_deref(),
                &target_dir,
            )
            .map_err(broker_err_to_rpc)?;

        state
            .approvals
            .remove(&pending.approval_id)
            .map_err(|e| (-32000, e.to_string(), None))?;

        let _ = state.emit_event(
            &pending.run_id,
            &TaskEventPayload::ApprovalResolved {
                approval_id: pending.approval_id.clone(),
                approved: true,
            },
        );

        return Ok(serde_json::json!({
            "resolved": true,
            "approval_id": pending.approval_id,
            "approved": true,
            "export_result": export_result
        }));
    }

    state
        .approvals
        .remove(&pending.approval_id)
        .map_err(|e| (-32000, e.to_string(), None))?;
    let _ = state.emit_event(
        &pending.run_id,
        &TaskEventPayload::ApprovalResolved {
            approval_id: pending.approval_id.clone(),
            approved: req.approved,
        },
    );

    Ok(serde_json::json!({
        "resolved": true,
        "approval_id": pending.approval_id,
        "approved": req.approved
    }))
}

#[cfg(test)]
mod workspace_freeze_review_tests {
    use super::*;
    use atomium_core::{LeaseMode, LeaseRequest};
    use atomium_protocol::{
        CredentialSpec, EgressBinding, IdentityProfile, LocalePolicy, ProfileState, RunStartRequest,
    };
    use std::sync::Arc;
    use tokio::sync::Notify;

    use crate::session_engine::handle_runs_start;

    #[tokio::test]
    async fn approval_preserves_absolute_target_and_sanitizes_production_events() {
        let Some(root) = std::env::var_os("ATOMIUM_TEST_PRIVATE_HOME").map(PathBuf::from) else {
            let root =
                std::env::temp_dir().join(format!("approval-private-{}", uuid::Uuid::now_v7()));
            fs::create_dir_all(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["rpc::workspaces::workspace_freeze_review_tests::approval_preserves_absolute_target_and_sanitizes_production_events", "--exact", "--nocapture"])
                .env("ATOMIUM_TEST_PRIVATE_HOME", &root).env("HOME", &root)
                .env_remove("ATOMIUM_BROKER_DIR").output().unwrap();
            let success = output.status.success();
            let marker = root.file_name().unwrap().to_string_lossy();
            let clean = [&output.stdout, &output.stderr].into_iter().all(|bytes| {
                !bytes
                    .windows(marker.len())
                    .any(|part| part == marker.as_bytes())
            });
            fs::remove_dir_all(root).unwrap();
            assert!(clean, "identity reached test output");
            assert!(success, "production approval privacy child failed");
            return;
        };
        let marker = root.file_name().unwrap().to_string_lossy();
        let source = root.join("project");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("sample"), b"original").unwrap();
        let state = DaemonState::open(&root.join("state.sqlite")).unwrap();
        let ws = state.broker.import_and_record(&source, None, None).unwrap();
        fs::write(Path::new(&ws.working_dir).join("sample"), b"updated").unwrap();
        let candidate = state
            .broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap()
            .0;
        let mut live = state.subscribe_live_events();
        let approval = handle_approvals_request(
            &state,
            ApprovalCreateRequest {
                candidate_id: candidate.candidate_id,
                candidate_digest: candidate.candidate_digest,
                run_id: None,
                action_kind: None,
                summary: None,
            },
        )
        .await
        .unwrap();
        assert!(
            approval
                .target_dir
                .as_ref()
                .is_some_and(|p| Path::new(p).is_absolute()),
            "approval target lost absolute-path contract"
        );
        assert!(
            approval
                .target_dir
                .as_ref()
                .is_some_and(|p| Path::new(p) == source),
            "approval target changed"
        );
        let listed = handle_approvals_list(&state).unwrap();
        assert!(
            listed
                .first()
                .is_some_and(|p| p.target_dir == approval.target_dir),
            "approval list target differs"
        );
        let event = live.recv().await.unwrap();
        let replay = state.leases.query_events_after(0).unwrap();
        for value in [
            serde_json::to_string(&event).unwrap(),
            serde_json::to_string(&replay).unwrap(),
        ] {
            assert!(
                !value.contains(marker.as_ref()),
                "identity reached production event"
            );
        }
        fn inspect(dir: &Path, marker: &[u8]) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    inspect(&path, marker);
                } else {
                    let bytes = fs::read(path).unwrap();
                    assert!(
                        !bytes.windows(marker.len()).any(|part| part == marker),
                        "identity reached persistent state"
                    );
                }
            }
        }
        inspect(&root, marker.as_bytes());
    }

    #[tokio::test]
    async fn approval_checks_actual_parent_spelling_before_persisting() {
        let root =
            std::env::temp_dir().join(format!("atomium-approval-path-{}", uuid::Uuid::now_v7()));
        let host = root.join("host");
        fs::create_dir_all(host.join("SOURCE")).unwrap();
        let state = DaemonState::open(&root.join("state.sqlite")).unwrap();
        let ws = state.broker.import_and_record(&host, None, None).unwrap();
        let work = Path::new(&ws.working_dir);
        fs::create_dir(work.join("source")).unwrap();
        fs::write(work.join("source/new"), b"fixture").unwrap();
        let candidate = state
            .broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap()
            .0;
        let request = ApprovalCreateRequest {
            candidate_id: candidate.candidate_id,
            candidate_digest: candidate.candidate_digest,
            run_id: None,
            action_kind: None,
            summary: None,
        };
        let err = handle_approvals_request(&state, request).await.unwrap_err();
        assert_eq!(
            (err.0, err.2),
            (
                -32012,
                Some(serde_json::json!({"kind":"case_fold_collision"}))
            )
        );
        assert!(state.approvals.list().unwrap().is_empty());
        assert!(!host.join("SOURCE/new").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn broker_path_kinds_are_machine_readable() {
        for (err, kind) in [
            (BrokerError::ReservedPath("p".into()), "reserved_path"),
            (
                BrokerError::CaseOnlyRename("p".into()),
                "case_only_rename_unsupported",
            ),
        ] {
            let (code, _, data) = broker_err_to_rpc(err);
            assert_eq!(code, -32012);
            assert_eq!(data.unwrap()["kind"], kind);
        }
    }

    #[tokio::test]
    async fn freeze_rejects_workspace_lease_before_active_run_registration() {
        let root =
            std::env::temp_dir().join(format!("atomium-freeze-review-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(root.join("host")).unwrap();
        fs::write(root.join("host/file"), b"baseline").unwrap();
        let state = Arc::new(DaemonState::open(&root.join("state.sqlite")).unwrap());
        let ws = state
            .broker
            .import_and_record(&root.join("host"), None, None)
            .unwrap();
        state
            .leases
            .acquire_all(
                "run-pending",
                vec![LeaseRequest {
                    resource_key: format!("workspace:{}", ws.workspace_id),
                    mode: LeaseMode::Exclusive,
                }],
                60,
            )
            .unwrap();
        assert!(state.active_runs.lock().await.is_empty());
        let result = handle_candidates_freeze(
            &state,
            CandidateFreezeRequest {
                workspace_id: ws.workspace_id.clone(),
                run_id: None,
                limits: None,
            },
        )
        .await;
        assert_eq!(result.unwrap_err().0, -32009);
        state.leases.release_all("run-pending").unwrap();
        assert!(handle_candidates_freeze(
            &state,
            CandidateFreezeRequest {
                workspace_id: ws.workspace_id,
                run_id: None,
                limits: None,
            }
        )
        .await
        .is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn freeze_is_rejected_at_spawn_hook_and_failed_spawn_removes_pending_run() {
        let root =
            std::env::temp_dir().join(format!("atomium-spawn-review-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(root.join("host")).unwrap();
        fs::write(root.join("host/file"), b"baseline").unwrap();
        let state = Arc::new(
            DaemonState::open(&root.join("state.sqlite"))
                .unwrap()
                .with_unsandboxed_dev_mode(true),
        );
        state
            .vault
            .write_blob("test-key", b"synthetic-test-credential")
            .unwrap();
        state
            .profiles
            .upsert(&IdentityProfile {
                id: "spawn-review".into(),
                display_name: "spawn review".into(),
                agent_kind: "test".into(),
                credential: CredentialSpec::ApiKey {
                    vault_secret_id: "test-key".into(),
                    model_alias: "test".into(),
                    max_concurrent_runs: 1,
                },
                egress: EgressBinding {
                    upstream_proxy_id: None,
                    fail_closed: true,
                },
                locale_policy: LocalePolicy {
                    timezone: None,
                    lang: None,
                },
                state: ProfileState::Active,
            })
            .unwrap();
        let ws = state
            .broker
            .import_and_record(&root.join("host"), None, None)
            .unwrap();
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        *state.before_spawn_hook.lock().await = Some((entered.clone(), resume.clone()));
        let st = state.clone();
        let workspace_id = ws.workspace_id.clone();
        let task = tokio::spawn(async move {
            handle_runs_start(
                &st,
                RunStartRequest {
                    profile_id: "spawn-review".into(),
                    program: "/no-such-atomium-test-program".into(),
                    args: vec![],
                    env: Default::default(),
                    workspace_id: Some(workspace_id),
                    upstream_proxy_addr: None,
                    allowed_egress_hosts: vec![],
                    timeout_ms: None,
                },
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        let result = handle_candidates_freeze(
            &state,
            CandidateFreezeRequest {
                workspace_id: ws.workspace_id.clone(),
                run_id: None,
                limits: None,
            },
        )
        .await;
        assert_eq!(result.unwrap_err().0, -32009);
        resume.notify_one();
        assert!(task.await.unwrap().is_err());
        assert!(state.active_runs.lock().await.is_empty());
        assert!(state.leases.list_active_leases().unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }
}
