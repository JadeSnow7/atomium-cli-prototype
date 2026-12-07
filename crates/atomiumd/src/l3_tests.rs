use crate::{
    l3::{Lifecycle, VmPhase, MAX_L3_VMS},
    DaemonState,
};
use atomium_runtime::L3VmConfig;
use std::{fs, path::PathBuf, sync::Arc};

pub(super) fn private_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!("l3-{}", uuid::Uuid::now_v7()));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}

#[tokio::test]
async fn missing_l3_artifacts_refuse_without_side_effects_even_after_dev_mode() {
    let root = private_root();
    let config = L3VmConfig::from_manifest(root.join("missing.json"));
    let state = Arc::new(
        DaemonState::open(&root.join("state.sqlite"))
            .unwrap()
            .with_unsandboxed_dev_mode(true)
            .with_l3_linux_vm(config),
    );
    let request = || {
        serde_json::from_value(serde_json::json!({"profile_id":"synthetic","program":"true"}))
            .unwrap()
    };
    assert_eq!(
        crate::session_engine::handle_runs_start(&state, request())
            .await
            .unwrap_err()
            .0,
        -32003
    );
    assert_eq!(
        crate::isolation::capabilities(&state)
            .await
            .unwrap()
            .backend
            .backend,
        "l3-linux-vm"
    );
    assert!(state.runs.list().unwrap().is_empty());
    assert!(state.leases.list_active_leases().unwrap().is_empty());
    assert!(state.runs.portal_grants(None).unwrap().is_empty());
    assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);
    crate::panic_control::panic(&state, None).await.unwrap();
    assert_eq!(
        crate::session_engine::handle_runs_start(&state, request())
            .await
            .unwrap_err()
            .0,
        -32002
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn ninth_vm_counts_every_phase_and_cannot_use_a_quarantined_slot() {
    let registry = Lifecycle::default();
    let phases = [
        VmPhase::Probing,
        VmPhase::Extracting,
        VmPhase::Running,
        VmPhase::CleanupUnverified,
    ];
    for n in 0..MAX_L3_VMS {
        let vm = registry.reserve(format!("run-{n}")).unwrap();
        if let Some(&phase) = phases.get(n) {
            registry.phase(&vm, phase).unwrap();
        }
    }
    let quarantined = registry.get("run-3").unwrap();
    assert!(registry.phase(&quarantined, VmPhase::Extracting).is_err());
    assert!(quarantined.admit(|| ()).is_err());
    assert!(registry.reserve("ninth".into()).is_err());
    assert_eq!(registry.snapshot().len(), 8);
}

#[test]
fn revoked_generation_cannot_execute_or_publish_running() {
    let registry = Lifecycle::default();
    let vm = registry.reserve("run-old".into()).unwrap();
    vm.revoke();
    assert!(vm.admit(|| panic!("revoked generation executed")).is_err());
    assert!(registry.phase(&vm, VmPhase::Running).is_err());
}

#[test]
fn independent_evidence_is_bound_to_generation_and_both_observations() {
    use crate::l3::Termination;
    assert!(!Termination::new(7, false, true).verified(7));
    assert!(!Termination::new(7, true, false).verified(7));
    assert!(!Termination::new(7, true, true).verified(8));
    assert!(Termination::new(7, true, true).verified(7));
}

#[tokio::test]
async fn l3_launch_validates_exec_frame_before_and_after_profile_env() {
    use atomium_protocol::RunStartRequest;
    use std::collections::HashMap;

    let root = private_root();
    let manifest = synthetic_manifest(&root);
    let state = fixture_state(&root, manifest);
    let oversized: RunStartRequest = serde_json::from_value(serde_json::json!({
        "profile_id": "test",
        "program": "/bin/echo",
        "args": ["x".repeat(65000), "y".repeat(600)],
    }))
    .unwrap();
    let err = crate::session_engine::handle_runs_start(&state, oversized)
        .await
        .unwrap_err();
    assert_eq!(err.0, -32602);
    assert_ra1(&state);
    assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);

    crate::isolation::refresh(&state, None).await.unwrap();
    let injected_key = format!("sk-synthetic-{}", uuid::Uuid::now_v7().simple());
    state
        .vault
        .write_blob("inj-key", injected_key.as_bytes())
        .unwrap();
    let injected_profile: atomium_protocol::IdentityProfile =
        serde_json::from_value(serde_json::json!({
            "id": "injected-codex",
            "display_name": "Injected Codex",
            "agent_kind": "codex",
            "credential": {
                "kind": "injected",
                "vault_blob_id": "inj-key",
                "upstream_origin": "https://api.openai.com",
                "inject": {
                    "kind": "bearer"
                }
            },
            "egress": {"upstream_proxy_id": null, "fail_closed": true},
            "locale_policy": {"timezone": "UTC", "lang": "en_US.UTF-8"},
            "state": "active"
        }))
        .unwrap();
    state.profiles.upsert(&injected_profile).unwrap();

    let extra_env = HashMap::from([
        ("ATOMIUM_BASE_URL".into(), "http://127.0.0.1:9180".into()),
        ("OPENAI_BASE_URL".into(), "http://127.0.0.1:9180/v1".into()),
        ("TZ".into(), "UTC".into()),
        ("LANG".into(), "en_US.UTF-8".into()),
        ("LC_ALL".into(), "en_US.UTF-8".into()),
    ]);
    let mut border_len = atomium_vm_proto::MAX_FRAME - 256;
    while atomium_vm_proto::validate_exec_parts(
        "/bin/echo",
        &["b".repeat(border_len + 1)],
        &HashMap::new(),
    )
    .is_ok()
    {
        border_len += 1;
    }
    let arg = "b".repeat(border_len);
    assert!(atomium_vm_proto::validate_exec_parts(
        "/bin/echo",
        std::slice::from_ref(&arg),
        &HashMap::new(),
    )
    .is_ok());
    assert!(atomium_vm_proto::validate_exec_parts(
        "/bin/echo",
        std::slice::from_ref(&arg),
        &extra_env,
    )
    .is_err());

    let border_req: RunStartRequest = serde_json::from_value(serde_json::json!({
        "profile_id": "injected-codex",
        "program": "/bin/echo",
        "args": [arg],
    }))
    .unwrap();
    let err = crate::session_engine::handle_runs_start(&state, border_req)
        .await
        .unwrap_err();
    assert_eq!(err.0, -32602);
    assert_ra1(&state);
    assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn guest_output_forwarder_redacts_secrets_enforces_bounds_and_respects_panic() {
    use atomium_protocol::{RunRecord, TaskEventPayload, TaskStatus};
    use base64::Engine;
    use std::sync::atomic::Ordering;

    let root = private_root();
    let state = DaemonState::open(&root.join("state.sqlite")).unwrap();
    let mut sub = state.subscribe_live_events();
    let run_id = format!("l3-{}", uuid::Uuid::now_v7());
    let at = crate::state::now_ms();
    let record = RunRecord {
        session_id: Some(format!("ses-{}", uuid::Uuid::now_v7())),
        run_id: run_id.clone(),
        profile_id: "test".into(),
        agent_kind: "codex".into(),
        program: "sha256:synthetic".into(),
        args: vec![],
        status: TaskStatus::Running,
        exit_code: None,
        proxy_port: None,
        cleanup_verified: false,
        token_refreshed: false,
        snapshot_version: None,
        reason: None,
        created_at_ms: at,
        updated_at_ms: at,
    };
    state.runs.upsert(&record).unwrap();

    let canary = format!("synthetic-canary-{}", uuid::Uuid::now_v7().simple());
    let encoded_canary = base64::engine::general_purpose::STANDARD.encode(&canary);
    let redactor = Arc::new(std::sync::Mutex::new(crate::redact::RunLogRedactor::new(
        crate::redact::SecretRedactor::from_secret_bytes(canary.as_bytes()),
        false,
    )));
    let mut forwarder = crate::l3::GuestOutputForwarder::new(&state, &run_id, redactor);
    forwarder.handle(
        false,
        false,
        format!("ok raw={canary} b64={encoded_canary}"),
    );
    forwarder.handle(true, false, "err line".into());
    forwarder.handle(
        false,
        false,
        "x".repeat(crate::redact::MAX_LOG_LINE_BYTES + 128),
    );
    let chunk = "k".repeat(4000);
    for _ in 0..270 {
        forwarder.handle(false, false, chunk.clone());
    }
    forwarder.handle(true, false, "stderr stays independent".into());
    assert!(!forwarder.discarded_during_panic);

    state.panic_latched.store(true, Ordering::SeqCst);
    forwarder.handle(true, false, "suppressed after panic".into());
    assert!(forwarder.discarded_during_panic);

    let mut log_lines = Vec::new();
    while let Ok(env) = sub.try_recv() {
        if let TaskEventPayload::LogLine { stream, line } = env.payload {
            log_lines.push((stream, line));
        }
    }
    assert!(
        log_lines[0].0 == "stdout"
            && log_lines[0].1.contains("<redacted:sha256:")
            && !log_lines[0].1.contains(&canary)
            && !log_lines[0].1.contains(&encoded_canary)
    );
    assert_eq!(log_lines[1], ("stderr".into(), "err line".into()));
    assert_eq!(
        log_lines[2],
        (
            "stdout".into(),
            "[atomium] log line truncated after 8192 bytes".into()
        )
    );
    assert!(log_lines.iter().any(|(s, l)| {
        s == "stdout"
            && l == &format!(
                "[atomium] stdout log truncated after {} bytes",
                crate::redact::MAX_LOG_STREAM_BYTES
            )
    }));
    assert!(log_lines
        .iter()
        .any(|(s, l)| s == "stderr" && l == "stderr stays independent"));
    assert!(!log_lines
        .iter()
        .any(|(_, l)| l.contains("suppressed after panic")));

    drop(state);
    for suffix in ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"] {
        let p = root.join(suffix);
        if p.exists() {
            let bytes = fs::read(&p).unwrap();
            assert!(!bytes.windows(canary.len()).any(|w| w == canary.as_bytes()));
            assert!(!bytes
                .windows(encoded_canary.len())
                .any(|w| w == encoded_canary.as_bytes()));
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "macos")]
fn retention_journal(state: &DaemonState) -> (String, PathBuf, serde_json::Value) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let id = format!("l3-{}", uuid::Uuid::now_v7());
    let dir = state.runs_dir.join(&id);
    fs::create_dir(&dir).unwrap();
    let disk = dir.join("workspace.ext4");
    fs::write(&disk, b"synthetic retained disk").unwrap();
    fs::write(dir.join("atomium-vm-host"), b"synthetic helper").unwrap();
    let metadata = fs::metadata(&disk).unwrap();
    let journal = serde_json::json!({
        "generation": 1, "helper": {"pid": i32::MAX, "start": 1}, "xpc": null,
        "disk": [metadata.dev(), metadata.ino(), metadata.len()],
        "boot_permitted": false, "phase": "Running", "retain": true,
        "proof": null, "retained_at_ms": null, "created_at_ms": 1,
        "manifest": "synthetic-pinned-manifest"
    });
    fs::write(
        dir.join("lease.json"),
        serde_json::to_vec(&journal).unwrap(),
    )
    .unwrap();
    fs::set_permissions(dir.join("lease.json"), fs::Permissions::from_mode(0o600)).unwrap();
    (id, dir, journal)
}

#[cfg(target_os = "macos")]
#[test]
fn recovery_does_not_restart_retention_after_interrupted_stop() {
    for nested in [false, true] {
        let root = private_root();
        let state = DaemonState::open(&root.join("state.sqlite")).unwrap();
        let (_, dir, mut journal) = retention_journal(&state);
        if nested {
            let original = journal.clone();
            journal["original"] = original;
            journal["generation"] = 2.into();
            journal["phase"] = "Extracting".into();
        }
        let path = dir.join("lease.json");
        fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
        crate::l3::recover(&state.runs_dir, &state.runs, &state.broker, true).unwrap();
        let retained = dir.exists();
        drop(state);
        fs::remove_dir_all(root).unwrap();
        assert!(!retained, "recovery restarted the expired retention window");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn recovery_without_committed_final_credentials_disables_rescue() {
    for nested in [false, true] {
        for (committed, proof, marker) in [
            (false, false, Some(false)),
            (false, true, Some(false)),
            (true, true, Some(true)),
            (true, true, None),
        ] {
            let root = private_root();
            let state = DaemonState::open(&root.join("state.sqlite")).unwrap();
            let (_, dir, mut journal) = retention_journal(&state);
            journal["retained_at_ms"] = crate::state::now_ms().into();
            if let Some(marker) = marker {
                journal["credential_guard_committed"] = marker.into();
            }
            if committed {
                journal["phase"] = "Retained".into();
            }
            if proof {
                journal["proof"] = serde_json::json!({
                    "generation": 1, "group_empty": true, "vz_stopped": true
                });
            }
            if nested {
                let original = journal.clone();
                journal["original"] = original;
                journal["generation"] = 2.into();
                journal["proof"] = serde_json::Value::Null;
                journal["phase"] = "Extracting".into();
            }
            fs::write(
                dir.join("lease.json"),
                serde_json::to_vec(&journal).unwrap(),
            )
            .unwrap();
            crate::l3::recover(&state.runs_dir, &state.runs, &state.broker, true).unwrap();
            let recovered: serde_json::Value =
                serde_json::from_reader(fs::File::open(dir.join("lease.json")).unwrap()).unwrap();
            let can_rescue = recovered["manifest"].is_string();
            drop(state);
            fs::remove_dir_all(root).unwrap();
            assert_eq!(
                can_rescue, committed,
                "uncommitted credential guard survived recovery"
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn recovery_retention_uses_creation_bounds_and_preserves_existing_starts() {
    const TTL: i64 = 24 * 60 * 60 * 1000;
    for case in ["created", "birth", "record", "unknown", "existing"] {
        let root = private_root();
        let state = DaemonState::open(&root.join("state.sqlite")).unwrap();
        let (id, dir, mut journal) = retention_journal(&state);
        let now = crate::state::now_ms();
        let mut at = now;
        match case {
            "created" => journal["created_at_ms"] = (now - TTL / 2).into(),
            "birth" => {
                journal.as_object_mut().unwrap().remove("created_at_ms");
                at = now + TTL + 1;
            }
            "record" => {
                journal.as_object_mut().unwrap().remove("created_at_ms");
                let record = serde_json::from_value(serde_json::json!({
                    "run_id": id, "profile_id": "synthetic", "agent_kind": "codex",
                    "program": "synthetic", "args": [], "status": "running",
                    "cleanup_verified": false, "token_refreshed": false,
                    "created_at_ms": 1, "updated_at_ms": now
                }))
                .unwrap();
                state.runs.upsert(&record).unwrap();
            }
            "unknown" => {
                journal.as_object_mut().unwrap().remove("created_at_ms");
                at = 0;
            }
            "existing" => journal["retained_at_ms"] = now.into(),
            _ => unreachable!(),
        }
        fs::write(
            dir.join("lease.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        crate::l3::recover_at(&state.runs_dir, &state.runs, &state.broker, true, at).unwrap();
        if matches!(case, "created" | "existing") {
            let recovered: serde_json::Value =
                serde_json::from_reader(fs::File::open(dir.join("lease.json")).unwrap()).unwrap();
            let start = recovered["retained_at_ms"].as_i64().unwrap();
            assert_eq!(
                start,
                if case == "created" {
                    now - TTL / 2
                } else {
                    now
                }
            );
            crate::l3::recover_at(
                &state.runs_dir,
                &state.runs,
                &state.broker,
                true,
                start + TTL,
            )
            .unwrap();
        }
        let retained = dir.exists();
        drop(state);
        fs::remove_dir_all(root).unwrap();
        assert!(
            !retained,
            "retention failed to expire at the conservative deadline for {case}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn expired_recovery_remains_quarantined_until_the_disk_is_unheld() {
    let root = private_root();
    let state = DaemonState::open(&root.join("state.sqlite")).unwrap();
    let (id, dir, _) = retention_journal(&state);
    let disk = dir.join("workspace.ext4");
    let held = fs::File::open(&disk).unwrap();
    let registry = crate::l3::recover_at(
        &state.runs_dir,
        &state.runs,
        &state.broker,
        true,
        crate::state::now_ms(),
    )
    .unwrap();
    assert!(registry.get(&id).is_some());
    let journal: serde_json::Value =
        serde_json::from_reader(fs::File::open(dir.join("lease.json")).unwrap()).unwrap();
    assert_eq!(journal["phase"], "CleanupUnverified");
    assert_eq!(journal["retained_at_ms"], 1);
    assert_eq!(fs::read(&disk).unwrap(), b"synthetic retained disk");
    drop(held);
    let registry = crate::l3::recover_at(
        &state.runs_dir,
        &state.runs,
        &state.broker,
        true,
        crate::state::now_ms(),
    )
    .unwrap();
    assert!(registry.get(&id).is_none());
    assert!(!dir.exists());
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "macos")]
fn physical_root() -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let manifest = PathBuf::from(std::env::var_os("L3_MANIFEST").expect("physical fixture"));
    let root = manifest
        .parent()
        .unwrap()
        .join(format!("test-{}", uuid::Uuid::now_v7()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}

#[cfg(target_os = "macos")]
async fn physical_state(root: &std::path::Path) -> Arc<DaemonState> {
    let manifest = PathBuf::from(std::env::var_os("L3_MANIFEST").expect("pinned fixture manifest"));
    let state = fixture_state(root, manifest);
    *state.l3.resource_sample.lock().unwrap() = None;
    crate::isolation::refresh(&state, None).await.unwrap();
    state
}

pub(super) fn fixture_state(root: &std::path::Path, manifest: PathBuf) -> Arc<DaemonState> {
    let state = configured_state(root, manifest);
    *state.probe_outcome_injector.lock().unwrap() = Some(Default::default());
    *state.l3.resource_sample.lock().unwrap() = Some(crate::l3::resources::HostSample::healthy());
    state
}
fn configured_state(root: &std::path::Path, manifest: PathBuf) -> Arc<DaemonState> {
    let state = Arc::new(
        DaemonState::open(&root.join("state.sqlite"))
            .unwrap()
            .with_l3_linux_vm(L3VmConfig::from_manifest(manifest)),
    );
    let profile=serde_json::from_value(serde_json::json!({"id":"test","display_name":"Test","agent_kind":"codex","credential":{"kind":"api_key","vault_secret_id":"test-key","model_alias":"test","max_concurrent_runs":8},"egress":{"upstream_proxy_id":null,"fail_closed":true},"locale_policy":{"timezone":null,"lang":null},"state":"active"})).unwrap();
    state
        .vault
        .write_blob(
            "test-key",
            uuid::Uuid::now_v7().simple().to_string().as_bytes(),
        )
        .unwrap();
    state.profiles.upsert(&profile).unwrap();
    state
}
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the signed physical Mac fixture"]
async fn physical_probe_releases_its_slot_before_business_admission() {
    let root = physical_root();
    let manifest = PathBuf::from(std::env::var_os("L3_MANIFEST").expect("physical fixture"));
    let media = root.join("probe-media");
    fs::create_dir(&media).unwrap();
    for name in [
        "manifest.json",
        "Image",
        "initrd.gz",
        "atomium-vm-host",
        "guestd",
        "tools.img",
    ] {
        fs::copy(manifest.with_file_name(name), media.join(name)).unwrap();
    }
    let manifest = media.join("manifest.json");
    let state = Arc::new(
        DaemonState::open_probe(&root)
            .unwrap()
            .with_l3_linux_vm(L3VmConfig::from_manifest(manifest.clone())),
    );
    assert!(state.probe_outcome_injector.lock().unwrap().is_none());
    let socket_dir = private_root();
    let socket = socket_dir.join("control.sock");
    let listener = crate::bind_socket(&socket).unwrap();
    let server = tokio::spawn(crate::serve_listener(listener, state.clone()));
    crate::isolation::begin_live(&state, socket).await;
    // The first business request observes the completed boot round.
    crate::isolation::ensure(&state).await.unwrap();
    let result = crate::isolation::refresh(&state, None).await.unwrap();
    assert_eq!(
        result.all_mandatory_passed,
        result.evidence.iter().all(|e| e.passed)
    );
    assert_eq!(result.evidence.len(), 12);
    for item in &result.evidence {
        println!(
            "live {} passed={} {} {}",
            item.probe_id, item.passed, item.detail, item.actual
        );
    }
    for id in [
        "P01", "P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10", "P11", "P12",
    ] {
        let item = result.evidence.iter().find(|e| e.probe_id == id).unwrap();
        assert!(item.passed, "{id}: {}", item.actual);
    }
    assert!(result.all_mandatory_passed);
    state.isolation.age_test_row("P09");
    assert_eq!(
        workspace_rpc(
            &state,
            "runs.start",
            serde_json::to_value(synthetic_request()).unwrap()
        )
        .await
        .error
        .unwrap()
        .code,
        -32003
    );
    assert_ra1(&state);
    let renewed = crate::isolation::refresh(&state, Some(vec!["P09".into()]))
        .await
        .unwrap();
    assert!(renewed.all_mandatory_passed);
    let tools = media.join("tools.img");
    let pristine = fs::read(&tools).unwrap();
    fs::write(&tools, b"changed pinned media").unwrap();
    assert_eq!(
        workspace_rpc(
            &state,
            "runs.start",
            serde_json::to_value(synthetic_request()).unwrap()
        )
        .await
        .error
        .unwrap()
        .code,
        -32003
    );
    assert_ra1(&state);
    fs::write(&tools, pristine).unwrap();
    let mut pins: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    pins.as_object_mut().unwrap().remove("tools");
    fs::write(&manifest, serde_json::to_vec(&pins).unwrap()).unwrap();
    let subset = crate::isolation::refresh(&state, Some(vec!["P02".into()]))
        .await
        .unwrap();
    assert_eq!(subset.evidence.len(), 1);
    println!(
        "live P02 signed synthetic tools disk passed={} {}",
        subset.evidence[0].passed, subset.evidence[0].actual
    );
    assert!(subset.evidence[0].passed);
    assert!(!subset.all_mandatory_passed);
    fs::write(&manifest, b"{}").unwrap();
    assert_eq!(
        crate::session_engine::handle_runs_start(&state, synthetic_request())
            .await
            .unwrap_err()
            .0,
        -32003
    );
    server.abort();
    let _ = server.await;
    fs::remove_dir_all(socket_dir).unwrap();
    assert_ra1(&state);
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "macos")]
pub(super) fn check_private_output(bytes: &[u8], canary: &[u8]) {
    let home = PathBuf::from(std::env::var_os("HOME").expect("physical fixture home"));
    for value in [
        canary,
        home.as_os_str().as_encoded_bytes(),
        home.file_name().unwrap().as_encoded_bytes(),
    ] {
        assert!(
            !bytes.windows(value.len()).any(|w| w == value),
            "private material reached a host output"
        );
    }
}

#[cfg(target_os = "macos")]
fn physical_canary() -> String {
    static VALUE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VALUE
        .get_or_init(|| {
            if std::env::var_os("L3_TEST_STDIN").is_some() {
                let mut value = String::new();
                std::io::stdin().read_line(&mut value).unwrap();
                value.trim_end().to_owned()
            } else {
                atomium_core::EncryptedVault::digest_hex(uuid::Uuid::now_v7().as_bytes())
            }
        })
        .clone()
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires the signed helper and pinned physical Mac fixture"]
async fn physical_eight_vms_parallel_panic() {
    use std::time::{Duration, Instant};
    let root = physical_root();
    let state = physical_state(&root).await;
    if std::env::var_os("L3_TEST_STDIN").is_some() {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::stderr)
            .try_init()
            .unwrap();
        tracing::info!("physical_lifecycle_log_capture");
    }
    let canary = physical_canary();
    assert!(canary.len() >= 16);
    *state.l3.hooks.canaries.lock().unwrap() = Some(vec![canary.as_bytes().to_vec()]);
    let scan = |bytes: &[u8]| check_private_output(bytes, canary.as_bytes());
    let wal =
        atomium_core::sqlite_security::SecureSqliteConnection::open(root.join("state.sqlite"))
            .unwrap();
    wal.execute_batch("BEGIN; SELECT * FROM task_events;")
        .unwrap();
    let mut feed = state.subscribe_live_events();
    state
        .l3
        .hooks
        .force_kill
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let traffic = RightsTraffic::start();
    let mut ids = Vec::new();
    let mut errors = Vec::new();
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    let ws = state.broker.import_and_record(&source, None, None).unwrap();
    for slot in 0..MAX_L3_VMS {
        let script = if slot == 0 {
            "echo recovered > new-file && /bin/busybox chmod 700 new-file && /bin/busybox sync && exec /bin/busybox sleep 600"
        } else {
            "exec /bin/busybox sleep 600"
        };
        let req=serde_json::from_value(serde_json::json!({"profile_id":"test","program":"/bin/busybox","args":["sh","-c",script,canary],"workspace_id":(slot==0).then_some(&ws.workspace_id)})).unwrap();
        match crate::session_engine::handle_runs_start(&state, req).await {
            Ok(record) => ids.push(record.run_id),
            Err(e) => {
                errors.push(e.0);
                break;
            }
        }
    }
    let mut attributed = std::collections::BTreeSet::new();
    for id in &ids {
        let lease: serde_json::Value = serde_json::from_reader(
            fs::File::open(state.runs_dir.join(id).join("lease.json")).unwrap(),
        )
        .unwrap();
        assert!(attributed.insert((
            lease["xpc"]["pid"].as_i64().unwrap(),
            lease["xpc"]["start"].as_i64().unwrap()
        )));
        let mut ps = std::process::Command::new("/bin/ps");
        ps.args([
            "-ww",
            "-p",
            &lease["helper"]["pid"].to_string(),
            "-o",
            "command=",
        ])
        .stdout(std::process::Stdio::piped());
        let args = atomium_vm_proto::rights::with_spawn_guard(|| ps.spawn())
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert!(args.status.success());
        scan(&args.stdout);
    }
    if ids.len() == 8 {
        let ninth = crate::session_engine::handle_runs_start(&state, synthetic_request())
            .await
            .unwrap_err();
        assert_eq!(ninth.0, -32016);
        assert_eq!(state.l3.snapshot().len(), 8);
    }
    let rpc = serde_json::from_value(
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"daemon.panic","params":{}}),
    )
    .unwrap();
    let start = Instant::now();
    let (reply, _) = crate::dispatch(&rpc, &state).await;
    let elapsed = start.elapsed();
    drop(traffic);
    let value = serde_json::to_value(reply).unwrap();
    assert!(errors.is_empty(), "VM start failures {errors:?}");
    assert!(elapsed <= Duration::from_secs(5));
    assert_eq!(value["result"]["cleanup_unverified"], serde_json::json!([]));
    assert_eq!(value["result"]["stopped_runs"].as_array().unwrap().len(), 8);
    let retained = ids[0].clone();
    for id in ids {
        let dir = state.runs_dir.join(&id);
        assert!(state.runs.get(&id).unwrap().unwrap().cleanup_verified);
        let lease: serde_json::Value =
            serde_json::from_reader(fs::File::open(dir.join("lease.json")).unwrap()).unwrap();
        assert_eq!(lease["proof"]["generation"], lease["generation"]);
        assert_eq!(lease["proof"]["group_empty"], true);
        assert_eq!(lease["proof"]["vz_stopped"], true);
        use std::os::unix::fs::FileExt;
        let disk = fs::File::open(dir.join("workspace.ext4")).unwrap();
        let mut magic = [0u8; 2];
        disk.read_exact_at(&mut magic, 1080).unwrap();
        assert_eq!(
            magic,
            [0x53, 0xef],
            "retained workspace was not the mounted ext4 device"
        );
        assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    }
    for name in ["state.sqlite", "state.sqlite-wal"] {
        scan(&fs::read(root.join(name)).unwrap());
    }
    scan(&serde_json::to_vec(&state.runs.list().unwrap()).unwrap());
    scan(&serde_json::to_vec(&state.leases.query_events_after(0).unwrap()).unwrap());
    while let Ok(event) = feed.try_recv() {
        scan(&serde_json::to_vec(&event).unwrap());
    }
    assert_eq!(
        state
            .l3
            .hooks
            .scanned_helpers
            .load(std::sync::atomic::Ordering::SeqCst),
        8
    );
    assert!(state.l3.full());
    let source_hash = {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        std::io::copy(
            &mut fs::File::open(state.runs_dir.join(&retained).join("workspace.ext4")).unwrap(),
            &mut hash,
        )
        .unwrap();
        hex::encode(hash.finalize())
    };
    let rescued = workspace_rpc(
        &state,
        "workspaces.rescue",
        serde_json::json!({"retained_disk_id":retained}),
    )
    .await
    .result
    .unwrap();
    assert_eq!(rescued["source_disk_sha256"], source_hash);
    eprintln!("retained source disk sha256={source_hash}");
    assert_eq!(rescued["crash_consistent_only"], true);
    assert!(!state.l3.full() && !state.runs_dir.join(&retained).exists());
    assert!(!source.join("new-file").exists());
    approve_recovery(&state, &rescued).await;
    assert_eq!(fs::read(source.join("new-file")).unwrap(), b"recovered\n");
    for name in ["state.sqlite", "state.sqlite-wal"] {
        scan(&fs::read(root.join(name)).unwrap());
    }
    drop(wal);
    eprintln!(
        "eight physical VMs, panic RPC elapsed_ms={}",
        elapsed.as_millis()
    );
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_waits_for_all_eight_revocations_in_parallel() {
    use std::time::{Duration, Instant};
    let root = private_root();
    let state = Arc::new(DaemonState::open(&root.join("state.sqlite")).unwrap());
    let rendezvous = Arc::new(tokio::sync::Barrier::new(8));
    for n in 0..8 {
        let vm = state.l3.reserve(format!("synthetic-{n}")).unwrap();
        let barrier = rendezvous.clone();
        tokio::spawn(async move {
            while !vm.revoked() {
                tokio::task::yield_now().await;
            }
            barrier.wait().await;
            tokio::time::sleep(Duration::from_millis(650)).await;
            vm.done.send_replace(Some(n != 7));
        });
    }
    let start = Instant::now();
    let panic = crate::panic_control::panic(&state, None).await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(panic.stopped_runs.len(), 8);
    assert_eq!(panic.cleanup_unverified, ["synthetic-7"]);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the signed physical Mac fixture"]
async fn physical_cancel_panic_and_independent_evidence() {
    use std::{sync::atomic::Ordering, time::Duration};
    for scenario in ["cancel", "panic", "missing_vz", "missing_group", "forced"] {
        let root = physical_root();
        let state = physical_state(&root).await;
        let hooks = &state.l3.hooks;
        let prepare = matches!(scenario, "cancel" | "panic");
        hooks.pause_before_exec.store(prepare, Ordering::SeqCst);
        hooks
            .missing_vz
            .store(scenario == "missing_vz", Ordering::SeqCst);
        hooks
            .missing_group
            .store(scenario == "missing_group", Ordering::SeqCst);
        hooks
            .force_kill
            .store(scenario == "forced", Ordering::SeqCst);
        let daemon = state.clone();
        let start = tokio::spawn(async move {
            let req=serde_json::from_value(serde_json::json!({"profile_id":"test","program":"/bin/busybox","args":["sleep","120"]})).unwrap();
            crate::session_engine::handle_runs_start(&daemon, req).await
        });
        let id = if prepare {
            tokio::time::timeout(Duration::from_secs(70), hooks.prepared.notified())
                .await
                .unwrap();
            state.l3.snapshot()[0].run_id().to_owned()
        } else {
            tokio::time::timeout(Duration::from_secs(70), hooks.executed.notified())
                .await
                .unwrap();
            state.l3.snapshot()[0].run_id().to_owned()
        };
        if scenario == "cancel" {
            let req = serde_json::from_value(serde_json::json!({"run_id":id})).unwrap();
            crate::session_engine::handle_runs_cancel(&state, req)
                .await
                .unwrap();
        } else {
            let panic = crate::panic_control::panic(&state, None).await.unwrap();
            assert_eq!(
                panic.cleanup_unverified.contains(&id),
                scenario.starts_with("missing"),
                "scenario {scenario}"
            );
        }
        assert_eq!(start.await.unwrap().is_err(), prepare);
        assert_eq!(
            hooks.exec_count.load(Ordering::SeqCst),
            usize::from(!prepare)
        );
        let dir = state.runs_dir.join(&id);
        let record = state.runs.get(&id).unwrap().unwrap();
        assert_eq!(record.cleanup_verified, !scenario.starts_with("missing"));
        if scenario.starts_with("missing") {
            assert_eq!(
                record.status,
                atomium_protocol::TaskStatus::CleanupUnverified
            );
            assert!(dir.join("workspace.ext4").is_file());
            assert!(dir.join("overlay").exists());
            for n in 0..7 {
                state.l3.reserve(format!("pending-{n}")).unwrap();
            }
            assert!(state.l3.reserve("over-quota".into()).is_err());
            drop(state);
            let recovered = DaemonState::open(&root.join("state.sqlite")).unwrap();
            assert!(recovered.runs.get(&id).unwrap().unwrap().cleanup_verified);
            assert!(dir.join("workspace.ext4").is_file());
            assert!(!dir.join("overlay").exists());
        } else if scenario == "cancel" {
            assert!(!dir.exists());
        } else {
            assert!(dir.join("workspace.ext4").is_file());
            assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
        }
        fs::remove_dir_all(root).unwrap();
    }
}

pub(super) fn synthetic_manifest(root: &std::path::Path) -> PathBuf {
    let source = root.join("artifacts");
    fs::create_dir(&source).unwrap();
    let mut m = serde_json::Map::new();
    for (name, key) in [
        ("Image", "kernel"),
        ("initrd.gz", "initrd"),
        ("guestd", "guestd"),
        ("atomium-vm-host", "helper"),
    ] {
        fs::write(source.join(name), name).unwrap();
        m.insert(
            key.into(),
            atomium_core::EncryptedVault::digest_hex(name.as_bytes()).into(),
        );
    }
    let path = source.join("manifest.json");
    fs::write(&path, serde_json::to_vec(&m).unwrap()).unwrap();
    path
}

fn assert_ra1(state: &DaemonState) {
    assert!(state.runs.list().unwrap().is_empty());
    assert!(state.leases.list_active_leases().unwrap().is_empty());
    assert!(state.runs.portal_grants(None).unwrap().is_empty());
    assert!(state.l3.snapshot().is_empty());
    assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);
}
fn synthetic_request() -> atomium_protocol::RunStartRequest {
    serde_json::from_value(serde_json::json!({"profile_id":"test","program":"true"})).unwrap()
}

#[tokio::test]
async fn changed_artifacts_unsigned_helper_and_missing_probe_leave_no_resources() {
    let root = private_root();
    let manifest = synthetic_manifest(&root);
    let state = fixture_state(&root, manifest);
    for corruption in ["missing_helper", "tamper", "missing_probe", "signature"] {
        let helper = root.join("artifacts/atomium-vm-host");
        let initrd = root.join("artifacts/initrd.gz");
        fs::write(&helper, b"atomium-vm-host").unwrap();
        fs::write(&initrd, b"initrd.gz").unwrap();
        match corruption {
            "missing_helper" => fs::remove_file(helper).unwrap(),
            "tamper" => fs::write(initrd, b"changed").unwrap(),
            _ => (),
        }
        state
            .probe_outcome_injector
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .failed_probe_ids = if corruption == "missing_probe" {
            vec!["P11".into()]
        } else {
            vec![]
        };
        crate::isolation::refresh(&state, None).await.unwrap();
        let denied = crate::session_engine::handle_runs_start(&state, synthetic_request())
            .await
            .unwrap_err();
        assert_eq!(denied.0, -32003);
        assert_ra1(&state);
    }
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn probe_timeout_has_zero_side_effects() {
    let root = private_root();
    let state = fixture_state(&root, synthetic_manifest(&root));
    let _gate = state.isolation.probe_gate.lock().await;
    assert!(crate::isolation::refresh(&state, None).await.is_err());
    let denied = crate::session_engine::handle_runs_start(&state, synthetic_request())
        .await
        .unwrap_err();
    assert_eq!(denied.0, -32003);
    assert_ra1(&state);
    fs::remove_dir_all(root).unwrap();
}

pub(super) struct RightsTraffic {
    stop: Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl RightsTraffic {
    pub(super) fn start() -> Self {
        use atomium_vm_proto::{
            rights::{receive, send},
            HelperToHost, Purpose,
        };
        use std::{
            io::Read,
            os::{fd::AsFd, unix::net::UnixStream},
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(std::sync::Barrier::new(5));
        let threads = (0..4)
            .map(|_| {
                let stop = stop.clone();
                let ready = ready.clone();
                std::thread::spawn(move || {
                    let (mut tx, mut rx) = UnixStream::pair().unwrap();
                    ready.wait();
                    loop {
                        let (fd, mut witness) = UnixStream::pair().unwrap();
                        send(
                            &mut tx,
                            1,
                            &HelperToHost::Connected {
                                conn_id: 1,
                                purpose: Purpose::Control,
                            },
                            Some(fd.as_fd()),
                        )
                        .unwrap();
                        let (_, adopted) = receive::<HelperToHost>(&mut rx, 1).unwrap();
                        drop((fd, adopted));
                        use std::os::fd::AsRawFd;
                        let mut poll = libc::pollfd {
                            fd: witness.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        assert_eq!(
                            unsafe { libc::poll(&mut poll, 1, 500) },
                            1,
                            "handed-off descriptor remains open"
                        );
                        assert_eq!(
                            witness.read(&mut [0]).unwrap(),
                            0,
                            "child inherited a handed-off descriptor"
                        );
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                })
            })
            .collect();
        ready.wait();
        Self { stop, threads }
    }
}
impl Drop for RightsTraffic {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
    }
}

#[cfg(target_os = "macos")]
async fn socket_rpc(
    path: &std::path::Path,
    method: &str,
    params: serde_json::Value,
) -> atomium_protocol::JsonRpcResponse {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
    let mut bytes = serde_json::to_vec(
        &serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
    )
    .unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).await.unwrap();
    bytes.clear();
    BufReader::new(stream)
        .take(1 << 20)
        .read_until(b'\n', &mut bytes)
        .await
        .unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));
    serde_json::from_slice(&bytes).unwrap()
}

async fn workspace_rpc(
    state: &Arc<DaemonState>,
    method: &str,
    params: serde_json::Value,
) -> atomium_protocol::JsonRpcResponse {
    #[cfg(target_os = "macos")]
    if let Some(socket) = state.isolation.live_test_socket() {
        return socket_rpc(socket, method, params).await;
    }
    let req = serde_json::from_value(
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
    )
    .unwrap();
    crate::dispatch(&req, state).await.0
}

#[tokio::test]
async fn retained_controls_reject_unknown_paths_and_unknown_disks() {
    use serde_json::json;
    let root = private_root();
    let state = Arc::new(DaemonState::open(&root.join("state.sqlite")).unwrap());
    let reply = workspace_rpc(&state, "workspaces.retained_list", json!({})).await;
    assert_eq!(reply.result, Some(json!({"disks":[]})));
    for method in ["workspaces.retained_discard", "workspaces.rescue"] {
        assert_eq!(
            workspace_rpc(
                &state,
                method,
                json!({"retained_disk_id":"unknown","source_dir":"/tmp"})
            )
            .await
            .error
            .unwrap()
            .code,
            -32602
        );
        assert_eq!(
            workspace_rpc(&state, method, json!({"retained_disk_id":"unknown"}))
                .await
                .error
                .unwrap()
                .code,
            -32004
        );
    }
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn extraction_reuses_one_of_eight_slots_and_rejects_a_second_owner() {
    let slots = Lifecycle::default();
    for n in 0..8 {
        let vm = slots.reserve(n.to_string()).unwrap();
        slots.phase(&vm, VmPhase::Retained).unwrap();
    }
    let old = slots.get("0").unwrap();
    let new = slots
        .claim_retained(
            &old,
            VmPhase::Extracting,
            Some(crate::l3::resources::HostSample::healthy()),
        )
        .unwrap();
    assert!(!Arc::ptr_eq(&new, &old));
    assert!(slots.full());
    assert!(slots
        .claim_retained(
            &old,
            VmPhase::Extracting,
            Some(crate::l3::resources::HostSample::healthy())
        )
        .is_err());
    assert!(slots
        .claim_retained(
            &new,
            VmPhase::Extracting,
            Some(crate::l3::resources::HostSample::healthy())
        )
        .is_err());
    assert!(slots.reserve("ninth".into()).is_err());
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a signed physical Mac fixture"]
async fn physical_workspace_freeze_and_rescue_review() {
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    for rescue in [false, true] {
        let root = physical_root();
        let state = physical_state(&root).await;
        let host = root.join("source");
        fs::create_dir(&host).unwrap();
        fs::write(host.join("script"), b"baseline").unwrap();
        fs::set_permissions(host.join("script"), fs::Permissions::from_mode(0o700)).unwrap();
        let ws = state.broker.import_and_record(&host, None, None).unwrap();
        let program = if rescue {
            "test -x script && echo changed > script && /bin/busybox sync && exec /bin/busybox sleep 120"
        } else {
            "test -x script && echo changed > script"
        };
        let req=serde_json::from_value(json!({"profile_id":"test","workspace_id":ws.workspace_id,"program":"/bin/busybox","args":["sh","-c",program]})).unwrap();
        let run = crate::session_engine::handle_runs_start(&state, req)
            .await
            .unwrap();
        let vm = state.l3.get(&run.run_id);
        let candidate = if rescue {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            crate::panic_control::panic(&state, None).await.unwrap();
            let disks = workspace_rpc(&state, "workspaces.retained_list", json!({}))
                .await
                .result
                .unwrap();
            let disk = &disks["disks"][0];
            assert_eq!(disk["run_id"], run.run_id);
            let reply = workspace_rpc(
                &state,
                "workspaces.rescue",
                json!({"retained_disk_id":disk["retained_disk_id"]}),
            )
            .await;
            assert!(state
                .panic_latched
                .load(std::sync::atomic::Ordering::SeqCst));
            reply.result.unwrap()
        } else {
            if let Some(vm) = vm {
                assert!(
                    vm.wait(std::time::Instant::now() + std::time::Duration::from_secs(30))
                        .await
                );
            }
            workspace_rpc(
                &state,
                "candidates.freeze",
                json!({"workspace_id":ws.workspace_id,"run_id":run.run_id}),
            )
            .await
            .result
            .unwrap()
        };
        assert_eq!(candidate["crash_consistent_only"], rescue);
        assert_eq!(fs::read(host.join("script")).unwrap(), b"baseline");
        let pending=workspace_rpc(&state,"approvals.request",json!({"candidate_id":candidate["candidate_id"],"candidate_digest":candidate["candidate_digest"]})).await.result.unwrap();
        let result=workspace_rpc(&state,"approvals.resolve",json!({"approval_id":pending["approval_id"],"candidate_digest":candidate["candidate_digest"],"baseline_digest":candidate["baseline_digest"],"patch_digest":candidate["patch_digest"],"approved":true})).await;
        assert!(result.error.is_none());
        assert_eq!(fs::read(host.join("script")).unwrap(), b"changed\n");
        assert_ne!(
            fs::metadata(host.join("script"))
                .unwrap()
                .permissions()
                .mode()
                & 0o100,
            0
        );
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(target_os = "macos")]
async fn approve_recovery(state: &Arc<DaemonState>, c: &serde_json::Value) {
    use serde_json::json;
    let req = json!({"candidate_id":c["candidate_id"],"candidate_digest":c["candidate_digest"]});
    let mut spoof = req.clone();
    spoof["run_id"] = json!("other");
    assert_eq!(
        workspace_rpc(state, "approvals.request", spoof)
            .await
            .error
            .unwrap()
            .code,
        -32011
    );
    let a = workspace_rpc(state, "approvals.request", req)
        .await
        .result
        .unwrap();
    let mut bind = json!({"approval_id":a["approval_id"],"approved":true,"candidate_digest":c["candidate_digest"]});
    assert_eq!(
        workspace_rpc(state, "approvals.resolve", bind.clone())
            .await
            .error
            .unwrap()
            .code,
        -32001
    );
    bind["baseline_digest"] = c["baseline_digest"].clone();
    bind["patch_digest"] = c["patch_digest"].clone();
    assert!(workspace_rpc(state, "approvals.resolve", bind)
        .await
        .result
        .is_some());
}

#[cfg(target_os = "macos")]
async fn workspace_writer(state: &Arc<DaemonState>, ws: &str, script: &str) -> String {
    let req=serde_json::from_value(serde_json::json!({"profile_id":"test","workspace_id":ws,"program":"/bin/busybox","args":["sh","-ec",script]})).unwrap();
    crate::session_engine::handle_runs_start(state, req)
        .await
        .unwrap()
        .run_id
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the signed physical Mac fixture"]
async fn physical_in_place_freeze_releases_broker_during_receipt() {
    use serde_json::json;
    use std::sync::atomic::Ordering;
    for cancel in [false, true] {
        let root = physical_root();
        let state = physical_state(&root).await;
        let source = root.join("src");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("old"), b"obsolete").unwrap();
        let ws = state.broker.import_and_record(&source, None, None).unwrap();
        let old = state
            .broker
            .freeze_candidate(&ws.workspace_id, None, None, None)
            .unwrap()
            .0;
        let approval = workspace_rpc(
            &state,
            "approvals.request",
            json!({"candidate_id":old.candidate_id,"candidate_digest":old.candidate_digest}),
        )
        .await;
        assert!(approval.error.is_none());
        let id = workspace_writer(
            &state,
            &ws.workspace_id,
            "echo replacement > new && /bin/busybox rm old && exec /bin/busybox sleep 120",
        )
        .await;
        state.l3.hooks.pause_stream.store(true, Ordering::SeqCst);
        let d = state.clone();
        let ws_id = ws.workspace_id;
        let cancel_id = id.clone();
        let freeze = tokio::spawn(async move {
            workspace_rpc(
                &d,
                "candidates.freeze",
                json!({"workspace_id":ws_id,"run_id":id}),
            )
            .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            state.l3.hooks.stream_entered.notified(),
        )
        .await
        .unwrap();
        assert!(state.broker_lock.try_lock().is_ok());
        assert_eq!(state.broker.list_candidates(None).unwrap().len(), 1);
        if cancel {
            let cancelled = workspace_rpc(&state, "runs.cancel", json!({"run_id":cancel_id})).await;
            assert!(cancelled.error.is_none());
            assert!(freeze.await.unwrap().error.is_some());
            assert_eq!(state.broker.list_candidates(None).unwrap().len(), 1);
            assert_eq!(state.approvals.list().unwrap().len(), 1);
            assert!(state.leases.list_active_leases().unwrap().is_empty());
            assert!(source.join("old").exists());
            drop(state);
            fs::remove_dir_all(root).unwrap();
            continue;
        }
        state.l3.hooks.pause_stream.store(false, Ordering::SeqCst);
        let c = freeze.await.unwrap().result.unwrap();
        assert_eq!(c["diff"]["added_files"], 1);
        assert_eq!(c["diff"]["deleted_files"], 1);
        assert!(state.leases.list_active_leases().unwrap().is_empty());
        assert_eq!(c["crash_consistent_only"], false);
        assert!(state.approvals.list().unwrap().is_empty());
        assert_eq!(
            state
                .broker
                .get_candidate(&old.candidate_id)
                .unwrap()
                .unwrap()
                .status,
            atomium_protocol::CandidateStatus::Invalidated
        );
        assert!(source.join("old").exists());
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the signed physical Mac fixture"]
async fn physical_polluted_and_corrupt_disks_refuse_the_entire_stream() {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    for case in [
        "reserved", "symlink", "content", "name", "combined", "corrupt",
    ] {
        let root = physical_root();
        let state = physical_state(&root).await;
        let source = root.join("src");
        fs::create_dir(&source).unwrap();
        let ws = state.broker.import_and_record(&source, None, None).unwrap();
        let canary = physical_canary();
        *state.l3.hooks.canaries.lock().unwrap() = Some(vec![canary.as_bytes().to_vec()]);
        let guard = if case == "name" {
            &state.l3.known_credentials
        } else {
            &state.portals.upstream_credentials
        };
        guard
            .lock()
            .unwrap()
            .add_known_credential(canary.as_bytes());
        let script=match case {
            "reserved"=>"mkdir_cmd=/bin/busybox; $mkdir_cmd mkdir -p .GIT/hooks; echo inert > .GIT/hooks/pre-commit".into(),
            "symlink"=>"/bin/busybox ln -s legitimate alias".into(),
            "content"=>format!("a={}; b={}; echo \"$a$b\" > injected-entry",&canary[..16],&canary[16..]),
            "name"=>format!("a={}; b={}; echo sample > \"$a$b\"",&canary[..16],&canary[16..]),
            "combined"=>format!("/bin/busybox mkdir -p .GIT/hooks; echo inert > .GIT/hooks/pre-commit; /bin/busybox ln -s legitimate alias; a={}; b={}; echo \"$a$b\" > injected-entry", &canary[..16], &canary[16..]),
            _=>":".into()
        };
        let cmd = format!(
            "echo valid > legitimate; {script}; /bin/busybox sync; exec /bin/busybox sleep 120"
        );
        let request = workspace_writer(&state, &ws.workspace_id, &cmd).await;
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        crate::panic_control::panic(&state, None).await.unwrap();
        let disk = state.runs_dir.join(&request).join("workspace.ext4");
        if case == "corrupt" {
            let f = fs::OpenOptions::new().write(true).open(&disk).unwrap();
            let len = f.metadata().unwrap().len();
            f.set_len(0).unwrap();
            f.set_len(len).unwrap();
            f.sync_all().unwrap();
        }
        let hash = || {
            let mut sha = Sha256::new();
            std::io::copy(&mut fs::File::open(&disk).unwrap(), &mut sha).unwrap();
            sha.finalize()
        };
        let before = hash();
        let wal =
            atomium_core::sqlite_security::SecureSqliteConnection::open(root.join("state.sqlite"))
                .unwrap();
        wal.execute_batch("BEGIN;SELECT * FROM task_events;")
            .unwrap();
        // A retained source keeps its credential exclusion after the daemon loses its memory.
        let state = if case == "name" {
            drop(state);
            Arc::new(
                DaemonState::open(&root.join("state.sqlite"))
                    .unwrap()
                    .with_l3_linux_vm(L3VmConfig::from_manifest(PathBuf::from(
                        std::env::var_os("L3_MANIFEST").unwrap(),
                    ))),
            )
        } else {
            state
        };
        *state.l3.hooks.canaries.lock().unwrap() = Some(vec![canary.as_bytes().to_vec()]);
        let params = json!({"retained_disk_id":request});
        let reply = workspace_rpc(&state, "workspaces.rescue", params.clone()).await;
        assert_eq!(reply.error.as_ref().unwrap().code, -32012);
        assert_eq!(hash(), before);
        assert!(state.broker.list_candidates(None).unwrap().is_empty());
        assert!(state.approvals.list().unwrap().is_empty());
        let check = |b: &[u8]| {
            for needle in [canary.as_bytes(), b"injected-entry", b"pre-commit"] {
                assert!(
                    !b.windows(needle.len()).any(|s| s == needle),
                    "raw input leaked"
                );
            }
        };
        for file in ["state.sqlite", "state.sqlite-wal"] {
            check(&fs::read(root.join(file)).unwrap());
        }
        check(&serde_json::to_vec(&reply).unwrap());
        check(&serde_json::to_vec(&state.runs.list().unwrap()).unwrap());
        check(&serde_json::to_vec(&state.leases.query_events_after(0).unwrap()).unwrap());
        drop(wal);
        assert_eq!(
            workspace_rpc(&state, "workspaces.retained_discard", params)
                .await
                .result
                .unwrap()["discarded"],
            true
        );
        assert!(!disk.exists());
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the signed physical Mac fixture"]
async fn physical_extraction_revocation_and_expiry() {
    use serde_json::json;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    for case in ["panic", "expired_before", "expired_during", "held"] {
        let root = physical_root();
        let state = physical_state(&root).await;
        let source = root.join("src");
        fs::create_dir(&source).unwrap();
        let ws = state.broker.import_and_record(&source, None, None).unwrap();
        let id = workspace_writer(&state, &ws.workspace_id, "exec /bin/busybox sleep 120").await;
        let params = json!({"retained_disk_id":id});
        assert_eq!(
            workspace_rpc(&state, "workspaces.rescue", params.clone())
                .await
                .error
                .unwrap()
                .code,
            -32009
        );
        crate::panic_control::panic(&state, None).await.unwrap();
        let disk = state.runs_dir.join(&id).join("workspace.ext4");
        match case {
            "held" => {
                let held = fs::File::open(&disk).unwrap();
                assert_eq!(
                    workspace_rpc(&state, "workspaces.rescue", params.clone())
                        .await
                        .error
                        .unwrap()
                        .code,
                    -32009
                );
                assert_eq!(
                    workspace_rpc(&state, "workspaces.retained_discard", params.clone())
                        .await
                        .error
                        .unwrap()
                        .code,
                    -32009
                );
                assert!(disk.exists());
                assert!(workspace_rpc(&state, "workspaces.retained_list", json!({}))
                    .await
                    .result
                    .unwrap()["disks"][0]["cleanup_unverified"]
                    .as_bool()
                    .unwrap());
                drop(state);
                let state = Arc::new(DaemonState::open(&root.join("state.sqlite")).unwrap());
                assert_eq!(
                    workspace_rpc(&state, "workspaces.retained_discard", params.clone())
                        .await
                        .error
                        .unwrap()
                        .code,
                    -32009
                );
                drop(held);
                drop(state);
                let state = Arc::new(DaemonState::open(&root.join("state.sqlite")).unwrap());
                assert!(workspace_rpc(&state, "workspaces.retained_discard", params)
                    .await
                    .result
                    .is_some());
                assert!(!disk.exists());
                drop(state);
                fs::remove_dir_all(root).unwrap();
                continue;
            }
            "expired_before" => {
                state
                    .l3
                    .hooks
                    .clock_advance_ms
                    .store(86_400_001, Ordering::SeqCst);
                assert!(workspace_rpc(&state, "workspaces.rescue", params)
                    .await
                    .error
                    .is_some());
                assert!(!disk.exists());
            }
            _ => {
                state.l3.hooks.pause_stream.store(true, Ordering::SeqCst);
                let daemon = state.clone();
                let req = params.clone();
                let rescue =
                    tokio::spawn(
                        async move { workspace_rpc(&daemon, "workspaces.rescue", req).await },
                    );
                tokio::time::timeout(
                    Duration::from_secs(90),
                    state.l3.hooks.stream_entered.notified(),
                )
                .await
                .unwrap();
                let info = workspace_rpc(&state, "workspaces.retained_list", json!({}))
                    .await
                    .result
                    .unwrap();
                let lease: serde_json::Value = serde_json::from_reader(
                    fs::File::open(state.runs_dir.join(&id).join("lease.json")).unwrap(),
                )
                .unwrap();
                assert_ne!(lease["generation"], lease["original"]["generation"]);
                assert_eq!(lease["disk_generation"], lease["original"]["generation"]);
                assert_eq!(info["disks"][0]["extracting"], true);
                for m in ["workspaces.rescue", "workspaces.retained_discard"] {
                    assert_eq!(
                        workspace_rpc(&state, m, params.clone())
                            .await
                            .error
                            .unwrap()
                            .code,
                        -32009
                    );
                }
                if case == "panic" {
                    let t = Instant::now();
                    let receipt = crate::panic_control::panic(&state, None).await.unwrap();
                    assert!(t.elapsed() <= Duration::from_secs(5));
                    assert!(receipt.cleanup_unverified.is_empty());
                    assert!(disk.exists());
                } else {
                    state
                        .l3
                        .hooks
                        .clock_advance_ms
                        .store(86_400_001, Ordering::SeqCst);
                    crate::l3::reap_expired(&state).await;
                    assert!(!disk.exists());
                }
                assert!(rescue.await.unwrap().error.is_some());
            }
        }
        assert!(state.broker.list_candidates(None).unwrap().is_empty());
        assert!(state.panic_latched.load(Ordering::SeqCst));
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(target_os = "macos")]
mod p0 {
    use super::*;
    use atomium_protocol::{CredentialSpec, InjectionMode, OAuthStorageMode, TaskStatus};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Notify;
    const ORIGIN: &str = "127.0.0.1";

    struct DeviceOpener(AtomicUsize);
    impl crate::portal::Opener for DeviceOpener {
        fn spawn(
            &self,
            cmd: crate::portal::OpenerCommand,
        ) -> std::io::Result<tokio::process::Child> {
            assert!(matches!(
                cmd.args[1].as_str(),
                "https://example.com/device/projected"
                    | "https://example.com/device/injected"
                    | "https://example.com/injected"
            ));
            self.0.fetch_add(1, Ordering::SeqCst);
            tokio::process::Command::new("/usr/bin/true").spawn()
        }
    }
    struct Origin {
        port: u16,
        held: Arc<Notify>,
        closed: Arc<Notify>,
        count: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }
    impl Drop for Origin {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    async fn origin(secret: String, state: &DaemonState) -> Origin {
        use tokio_rustls::{rustls, TlsAcceptor};
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec![ORIGIN.into()]).unwrap();
        *state.l3.hooks.test_ca.lock().unwrap() = Some(cert.der().to_vec());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        let tls = TlsAcceptor::from(Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key.into())
                .unwrap(),
        ));
        let listener = tokio::net::TcpListener::bind((ORIGIN, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = Arc::new(Notify::new());
        let closed = Arc::new(Notify::new());
        let count = Arc::new(AtomicUsize::new(0));
        let (h, c, n) = (held.clone(), closed.clone(), count.clone());
        let task = tokio::spawn(async move {
            let ack = Arc::new(Notify::new());
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let tls = tls.clone();
                let ack = ack.clone();
                let secret = secret.clone();
                let (h, c, n) = (h.clone(), c.clone(), n.clone());
                tokio::spawn(async move {
                    let mut sock = BufReader::new(tls.accept(sock).await.unwrap());
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        if sock.read_line(&mut head).await.unwrap() == 0 {
                            return;
                        }
                    }
                    let expected = format!("Authorization: Bearer {secret}");
                    assert!(
                        head.lines()
                            .filter(|l| l.eq_ignore_ascii_case(&expected))
                            .count()
                            == 1
                    );
                    assert!(head
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case(&format!("Host: {ORIGIN}:{port}"))));
                    assert!(
                        !head.to_lowercase().contains("guest")
                            && !head.to_lowercase().contains("x-remove")
                    );
                    n.fetch_add(1, Ordering::SeqCst);
                    let path = head.split_whitespace().nth(1).unwrap();
                    match path {
                        "/events" => {
                            let mut body = [0; 4];
                            sock.read_exact(&mut body).await.unwrap();
                            assert_eq!(&body, b"ping");
                            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nd\r\ndata: first\n\n\r\n").await.unwrap();
                            tokio::time::timeout(Duration::from_secs(10), ack.notified())
                                .await
                                .unwrap();
                            sock.write_all(b"e\r\ndata: second\n\n\r\n0\r\n\r\n")
                                .await
                                .unwrap();
                        }
                        "/redirect" => {
                            sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://other.invalid/replay\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                        }
                        "/hold" => {
                            h.notify_one();
                            let mut b = [0];
                            assert!(match sock.read(&mut b).await {
                                Ok(0) => true,
                                Err(e) => matches!(
                                    e.kind(),
                                    std::io::ErrorKind::UnexpectedEof
                                        | std::io::ErrorKind::ConnectionReset
                                ),
                                _ => false,
                            });
                            c.notify_one();
                        }
                        "/ack" | "/ok" => {
                            if path == "/ack" {
                                ack.notify_one();
                            }
                            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await
                                .unwrap();
                        }
                        _ => panic!("unexpected target"),
                    }
                });
            }
        });
        Origin {
            port,
            held,
            closed,
            count,
            task,
        }
    }
    async fn pending(state: &Arc<DaemonState>, session: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let res =
                    workspace_rpc(state, "portals.pending", json!({"session_id":session})).await;
                if let Some(p) = res.result.unwrap()["requests"].as_array().unwrap().first() {
                    break p.clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("guest did not reach the expected portal decision")
    }
    async fn run(
        state: &Arc<DaemonState>,
        profile: &str,
        mode: &str,
        ws: Option<&str>,
    ) -> atomium_protocol::RunRecord {
        let req = json!({"program":"l3-acceptance","profile_id":profile,"args":[mode],
            "env":{"FIXTURE_SETTING":"ready"},"workspace_id":ws,"allowed_egress_hosts":[ORIGIN],"timeout_ms":90000});
        serde_json::from_value(
            workspace_rpc(state, "runs.start", req)
                .await
                .result
                .unwrap(),
        )
        .unwrap()
    }
    async fn wait(state: &Arc<DaemonState>, id: &str) {
        if let Some(vm) = state.l3.get(id) {
            assert!(vm.wait(Instant::now() + Duration::from_secs(30)).await);
        }
    }
    pub(super) async fn verify(live: bool) {
        let root = physical_root();
        let manifest = PathBuf::from(std::env::var_os("L3_MANIFEST").unwrap());
        let mut state = if live {
            configured_state(&root, manifest.clone())
        } else {
            fixture_state(&root, manifest.clone())
        };
        let opener = Arc::new(DeviceOpener(AtomicUsize::new(0)));
        Arc::get_mut(&mut state).unwrap().portals.opener = Some(opener.clone());
        state.l3.hooks.test_loopback.store(true, Ordering::SeqCst);
        let mut control = None;
        if live {
            assert!(state.probe_outcome_injector.lock().unwrap().is_none());
            let socket_dir = private_root();
            let socket = socket_dir.join("control.sock");
            let listener = crate::bind_socket(&socket).unwrap();
            let server = tokio::spawn(crate::serve_listener(listener, state.clone()));
            let before = socket_rpc(&socket, "daemon.capabilities", json!({}))
                .await
                .result
                .unwrap();
            assert_eq!(before["backend"]["file_isolation"], "unverified");
            crate::isolation::begin_live(&state, socket.clone()).await;
            let startup_start = Instant::now();
            crate::isolation::ensure(&state)
                .await
                .expect("startup admission failed");
            println!(
                "live P01..P12 startup wait_ms={}",
                startup_start.elapsed().as_millis()
            );
            let refresh_start = Instant::now();
            let round = socket_rpc(&socket, "privacy.probe", json!({}))
                .await
                .result
                .unwrap();
            println!(
                "live P01..P12 full refresh_ms={}",
                refresh_start.elapsed().as_millis()
            );
            let evidence = round["evidence"].as_array().unwrap();
            let passes = evidence.iter().filter(|e| e["passed"] == true).count();
            println!(
                "live P01..P12 physical admission {passes}/{}",
                evidence.len()
            );
            for row in evidence {
                println!(
                    "live {} passed={} {} {}",
                    row["probe_id"].as_str().unwrap(),
                    row["passed"],
                    row["detail"].as_str().unwrap(),
                    row["actual"].as_str().unwrap()
                );
            }
            assert_eq!((evidence.len(), passes), (12, 12));
            assert_eq!(round["all_mandatory_passed"], true);
            let caps = socket_rpc(&socket, "daemon.capabilities", json!({}))
                .await
                .result
                .unwrap();
            assert_eq!(caps["backend"]["file_isolation"], "enforced");
            let matrix = socket_rpc(&socket, "privacy.matrix", json!({}))
                .await
                .result
                .unwrap();
            assert!(matrix["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["item_id"] == "host_files" && i["status"] == "enforced"));
            control = Some((server, socket_dir));
        } else {
            crate::isolation::refresh(&state, None).await.unwrap();
        }
        let key = physical_canary();
        let upstream = origin(key.clone(), &state).await;
        state.vault.write_blob("fixed", key.as_bytes()).unwrap();
        let mut profile = state.profiles.get("test").unwrap().unwrap();
        profile.id = "fixed".into();
        profile.credential = CredentialSpec::Injected {
            vault_blob_id: "fixed".into(),
            upstream_origin: format!("https://{ORIGIN}:{}", upstream.port),
            inject: InjectionMode::Bearer,
        };
        profile.locale_policy.timezone = Some("Etc/UTC".into());
        profile.locale_policy.lang = Some("C".into());
        state.profiles.upsert(&profile).unwrap();
        let projected = uuid::Uuid::now_v7().simple().to_string();
        *state.l3.hooks.canaries.lock().unwrap() =
            Some(vec![key.as_bytes().to_vec(), projected.as_bytes().to_vec()]);
        let snapshot = serde_json::to_vec(&json!({"tokens":{"access_token":projected}})).unwrap();
        let hash = state.vault.write_blob("snapshot", &snapshot).unwrap();
        profile.id = "projected".into();
        profile.credential = CredentialSpec::OauthSnapshot {
            vault_blob_id: "snapshot".into(),
            snapshot_version: 1,
            mode: OAuthStorageMode::IsolatedFile {
                relative_home_path: ".codex/auth.json".into(),
            },
            content_digest: hash,
        };
        state.profiles.upsert(&profile).unwrap();
        let wal =
            atomium_core::sqlite_security::SecureSqliteConnection::open(root.join("state.sqlite"))
                .unwrap();
        wal.execute_batch("BEGIN;SELECT * FROM task_events;")
            .unwrap();
        let (a, b) = tokio::join!(
            run(&state, "fixed", "injected", None),
            run(&state, "projected", "projected", None)
        );
        let conflict =
            serde_json::from_value(json!({"profile_id":"projected","program":"true"})).unwrap();
        assert_eq!(
            crate::session_engine::handle_runs_start(&state, conflict)
                .await
                .unwrap_err()
                .0,
            -32009
        );
        let mut decisions = Vec::new();
        for (record, mode) in [(&a, "injected"), (&b, "projected")] {
            let session = record.session_id.as_deref().unwrap();
            let p = pending(&state, session).await;
            assert_eq!(p["session_id"], session);
            let result=workspace_rpc(&state,"grants.create",json!({"session_id":session,"portal":"url.open","mode":"allow","scope":{"portal":"url.open","host":"example.com","path_prefix":format!("/{mode}"),"query":{"allowed_keys":[],"pinned":[]}},"uses_left":1,"expires_at_ms":crate::state::now_ms()+30000})).await;
            assert!(result.error.is_none());
            decisions.push(p);
        }
        // B reads its own grant while A still owns a different grant and has exhausted its quota.
        for p in decisions.into_iter().rev() {
            let reply = workspace_rpc(
                &state,
                "portals.decide",
                json!({"request_id":p["request_id"],"decision":"allow_once"}),
            )
            .await;
            assert_eq!(reply.result.unwrap()["opened"], true);
        }
        for record in [a, b] {
            wait(&state, &record.run_id).await;
            let done = state.runs.get(&record.run_id).unwrap().unwrap();
            assert_eq!(done.exit_code, Some(0));
            assert_eq!(done.status, TaskStatus::Completed);
            assert!(!done.token_refreshed);
            assert!(state
                .runs
                .portal_grants(record.session_id.as_deref())
                .unwrap()
                .iter()
                .all(|g| g.revoked_at_ms.is_some()));
        }
        assert_eq!(opener.0.load(Ordering::SeqCst), 3);
        assert_eq!(upstream.count.load(Ordering::SeqCst), 38);
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        let ws: atomium_protocol::WorkspaceSnapshot = serde_json::from_value(
            workspace_rpc(&state, "workspaces.import", json!({"source_dir":source}))
                .await
                .result
                .unwrap(),
        )
        .unwrap();
        let mut clean_rescue = None;
        if live {
            let clean = root.join("clean-source");
            fs::create_dir(&clean).unwrap();
            fs::write(clean.join("message"), "baseline").unwrap();
            let import = workspace_rpc(&state, "workspaces.import", json!({"source_dir":clean}))
                .await
                .result
                .unwrap();
            let ws = &import["workspace_id"];
            let start = |script: &str| {
                workspace_rpc(
                    &state,
                    "runs.start",
                    json!({"profile_id":"test","program":"/bin/busybox","args":["sh","-ec",script],"workspace_id":ws}),
                )
            };
            let complete = start("echo first > message").await.result.unwrap();
            wait(&state, complete["run_id"].as_str().unwrap()).await;
            let candidate = workspace_rpc(
                &state,
                "candidates.freeze",
                json!({"workspace_id":ws,"run_id":complete["run_id"]}),
            )
            .await
            .result
            .unwrap();
            assert_eq!(candidate["crash_consistent_only"], false);
            assert_eq!(fs::read(clean.join("message")).unwrap(), b"baseline");
            let held =
                start("echo rescued > message && /bin/busybox sync && exec /bin/busybox sleep 120")
                    .await
                    .result
                    .unwrap();
            clean_rescue = Some((held["run_id"].clone(), clean));
        }
        let mut copied = None;
        for panic in [false, true] {
            if panic {
                let r = run(&state, "projected", "contaminate", Some(&ws.workspace_id)).await;
                pending(&state, r.session_id.as_deref().unwrap()).await;
                copied = Some(r);
            }
            let record = run(&state, "fixed", "hold", None).await;
            tokio::time::timeout(Duration::from_secs(10), upstream.held.notified())
                .await
                .unwrap();
            pending(&state, record.session_id.as_deref().unwrap()).await;
            if panic {
                let result = workspace_rpc(&state, "daemon.panic", json!({}))
                    .await
                    .result
                    .unwrap();
                assert!(result["closed_portal_connections"].as_u64().unwrap() >= 2);
            } else {
                crate::l3::cancel(&state, state.l3.get(&record.run_id).unwrap())
                    .await
                    .unwrap();
            }
            tokio::time::timeout(Duration::from_secs(1), upstream.closed.notified())
                .await
                .unwrap();
            assert!(workspace_rpc(&state, "portals.pending", json!({}))
                .await
                .result
                .unwrap()["requests"]
                .as_array()
                .unwrap()
                .is_empty());
        }
        if let Some((held, source)) = clean_rescue {
            let candidate = workspace_rpc(
                &state,
                "workspaces.rescue",
                json!({"retained_disk_id":held}),
            )
            .await
            .result
            .unwrap();
            assert_eq!(candidate["crash_consistent_only"], true);
            approve_recovery(&state, &candidate).await;
            assert_eq!(fs::read(source.join("message")).unwrap(), b"rescued\n");
        }
        assert!(state.vault.read_blob("snapshot").unwrap() == snapshot);
        if let Some(path) = std::env::var_os("L3_TEST_CANDIDATE_DIFF") {
            let diff = fs::read(path).unwrap();
            for secret in [&key, &projected] {
                check_private_output(&diff, secret.as_bytes());
            }
        }
        for bytes in [
            fs::read(root.join("state.sqlite")).unwrap(),
            fs::read(root.join("state.sqlite-wal")).unwrap(),
            serde_json::to_vec(&state.runs.list().unwrap()).unwrap(),
            serde_json::to_vec(&state.leases.query_events_after(0).unwrap()).unwrap(),
        ] {
            for s in [&key, &projected] {
                check_private_output(&bytes, s.as_bytes());
            }
        }
        assert!(state.leases.list_active_leases().unwrap().is_empty());
        assert!(state.l3.hooks.scanned_helpers.load(Ordering::SeqCst) >= 4);
        drop(wal);
        if let Some((server, socket_dir)) = control {
            server.abort();
            let _ = server.await;
            fs::remove_dir_all(socket_dir).unwrap();
        }
        drop(state);
        let reopened = Arc::new(
            DaemonState::open(&root.join("state.sqlite"))
                .unwrap()
                .with_l3_linux_vm(L3VmConfig::from_manifest(manifest)),
        );
        let result = workspace_rpc(
            &reopened,
            "workspaces.rescue",
            json!({"retained_disk_id":copied.unwrap().run_id}),
        )
        .await;
        assert_eq!(result.error.unwrap().code, -32012);
        assert!(reopened
            .broker
            .list_candidates(Some(&ws.workspace_id))
            .unwrap()
            .is_empty());
        assert!(reopened.vault.read_blob("snapshot").unwrap() == snapshot);
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires physical Zero-NIC VMs and the locked tools disk"]
async fn physical_p0_sessions_and_credentials() {
    p0::verify(false).await;
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the signed physical Mac fixture"]
async fn signed_l3_admission_and_multi_session_rpc() {
    p0::verify(true).await;
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the locked physical tools fixture"]
async fn physical_p0_tools_tamper_refused_before_execution() {
    let root = physical_root();
    let source = PathBuf::from(std::env::var_os("L3_MANIFEST").unwrap());
    let media = root.join("media");
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&media).unwrap();
    let manifest = media.join("manifest.json");
    for name in [
        "manifest.json",
        "Image",
        "initrd.gz",
        "guestd",
        "atomium-vm-host",
        "tools.img",
    ] {
        fs::copy(source.parent().unwrap().join(name), media.join(name)).unwrap();
    }
    let state = fixture_state(&root, manifest.clone());
    crate::isolation::refresh(&state, None).await.unwrap();
    let tools = media.join("tools.img");
    use std::io::Write;
    fs::OpenOptions::new()
        .append(true)
        .open(&tools)
        .unwrap()
        .write_all(b"tamper")
        .unwrap();
    for manifest_changed in [false, true] {
        if manifest_changed {
            fs::copy(source.parent().unwrap().join("tools.img"), &tools).unwrap();
            let mut m: serde_json::Value =
                serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
            m["tools"] = "0".repeat(64).into();
            fs::write(&manifest, serde_json::to_vec(&m).unwrap()).unwrap();
        }
        assert_eq!(
            crate::session_engine::handle_runs_start(&state, synthetic_request())
                .await
                .unwrap_err()
                .0,
            -32003
        );
        assert_eq!(
            state
                .l3
                .hooks
                .exec_count
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn p0_rejects_unsupported_credentials_and_unsafe_locale_before_boot() {
    let root = private_root();
    let manifest = synthetic_manifest(&root);
    let state = fixture_state(&root, manifest);
    crate::isolation::refresh(&state, None).await.unwrap();
    let mut profile = state.profiles.get("test").unwrap().unwrap();
    let api = profile.credential.clone();
    for (credential, timezone, lang) in [
        (
            serde_json::json!({"kind":"adc","vault_blob_id":"fixture","project_id":null,"env_flag_name":"FLAG"}),
            None,
            None,
        ),
        (
            serde_json::json!({"kind":"oauth_snapshot","vault_blob_id":"fixture","mode":{"storage":"host_keychain_slot","service":"fixture","account":"fixture"},"snapshot_version":1,"content_digest":"unused"}),
            None,
            None,
        ),
        (serde_json::to_value(&api).unwrap(), Some("../etc"), None),
        (serde_json::to_value(&api).unwrap(), None, Some("C\n")),
    ] {
        profile.credential = serde_json::from_value(credential).unwrap();
        profile.locale_policy.timezone = timezone.map(str::to_owned);
        profile.locale_policy.lang = lang.map(str::to_owned);
        state.profiles.upsert(&profile).unwrap();
        assert_eq!(
            crate::session_engine::handle_runs_start(&state, synthetic_request())
                .await
                .unwrap_err()
                .0,
            -32003
        );
        assert_ra1(&state);
    }
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn resource_refusals_use_the_real_run_start_entry_without_side_effects() {
    use crate::l3::resources::HostSample;
    let root = private_root();
    let state = fixture_state(&root, synthetic_manifest(&root));
    let healthy = HostSample::healthy();
    let request = || {
        serde_json::from_value(serde_json::json!({"profile_id":"test","program":"/bin/true"}))
            .unwrap()
    };
    for (host, kind) in [
        (
            HostSample {
                runs_available: (8 << 30) - 1,
                ..healthy
            },
            "host_disk_capacity",
        ),
        (
            HostSample {
                broker_available: (12 << 30) - 1,
                ..healthy
            },
            "host_resource_orange",
        ),
        (
            HostSample {
                pressure: 2,
                ..healthy
            },
            "host_memory_pressure",
        ),
        (
            HostSample {
                pressure: 4,
                ..healthy
            },
            "host_memory_pressure",
        ),
        (
            HostSample {
                pressure: 0,
                ..healthy
            },
            "host_resource_unverified",
        ),
        (
            HostSample {
                total_ram_mib: 6144,
                ..healthy
            },
            "vm_memory_budget",
        ),
        (
            HostSample {
                swap_used: 8 << 30,
                ..healthy
            },
            "host_resource_orange",
        ),
    ] {
        *state.l3.resource_sample.lock().unwrap() = Some(host);
        let error = crate::session_engine::handle_runs_start(&state, request())
            .await
            .unwrap_err();
        assert_eq!(error.0, -32016);
        assert_eq!(error.2.unwrap()["kind"], kind);
        assert_ra1(&state);
        assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);
    }
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn verified_retained_disposal_works_when_host_observations_are_unavailable() {
    let root = private_root();
    let mut state = DaemonState::open(&root.join("state.sqlite")).unwrap();
    let (id, dir, mut journal) = retention_journal(&state);
    let now = crate::state::now_ms();
    journal["phase"] = "Retained".into();
    journal["proof"] = serde_json::json!({"generation":1,"group_empty":true,"vz_stopped":true});
    journal["retained_at_ms"] = now.into();
    journal["created_at_ms"] = now.into();
    journal["credential_guard_committed"] = true.into();
    fs::write(
        dir.join("lease.json"),
        serde_json::to_vec(&journal).unwrap(),
    )
    .unwrap();
    state.l3 =
        crate::l3::recover_at(&state.runs_dir, &state.runs, &state.broker, false, now).unwrap();
    assert!(state.l3.get(&id).is_some());
    *state.l3.resource_sample.lock().unwrap() = Some(crate::l3::resources::HostSample {
        pressure: 0,
        total_ram_mib: 0,
        runs_available: 0,
        broker_available: 0,
        swap_used: u64::MAX,
    });
    let state = Arc::new(state);
    let result = crate::l3::retained_rpc(
        &state,
        "workspaces.retained_discard",
        serde_json::json!({"retained_disk_id":id}),
    )
    .await
    .unwrap();
    assert_eq!(result["discarded"], true);
    assert!(state.l3.get(&id).is_none());
    assert!(!dir.exists());
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn startup_wait_reloads_profile_state_and_memory_role_before_reserving() {
    use crate::l3::resources::HostSample;
    for inactive in [false, true] {
        let root = private_root();
        let state = fixture_state(&root, synthetic_manifest(&root));
        *state.l3.resource_sample.lock().unwrap() = Some(HostSample {
            total_ram_mib: 7168,
            ..HostSample::healthy()
        });
        let (done, waiting) = tokio::sync::watch::channel(false);
        state.l3.startup.set(waiting).unwrap();
        let daemon = state.clone();
        let task = tokio::spawn(async move {
            crate::session_engine::handle_runs_start(&daemon, synthetic_request()).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while state.l3.panic_notice.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!task.is_finished());
        let mut profile = state.profiles.get("test").unwrap().unwrap();
        if inactive {
            profile.state = atomium_protocol::ProfileState::Disabled;
        } else {
            profile.agent_kind = "claude-code".into();
        }
        state.profiles.upsert(&profile).unwrap();
        crate::isolation::refresh(&state, None).await.unwrap();
        done.send_replace(true);
        let error = task.await.unwrap().unwrap_err();
        if inactive {
            assert_eq!(error.0, -32002);
        } else {
            assert_eq!(error.0, -32016);
            assert_eq!(error.2.unwrap()["kind"], "vm_memory_budget");
        }
        assert_ra1(&state);
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}
