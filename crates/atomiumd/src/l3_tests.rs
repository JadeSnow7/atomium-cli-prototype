use crate::{
    l3::{Lifecycle, VmPhase, MAX_L3_VMS},
    DaemonState,
};
use atomium_runtime::L3VmConfig;
use std::{fs, path::PathBuf, sync::Arc};

fn private_root() -> PathBuf {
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
    crate::isolation::refresh(&state, None).await.unwrap();
    state
}

fn fixture_state(root: &std::path::Path, manifest: PathBuf) -> Arc<DaemonState> {
    let state = Arc::new(
        DaemonState::open(&root.join("state.sqlite"))
            .unwrap()
            .with_l3_linux_vm(L3VmConfig::from_manifest(manifest)),
    );
    // L3-5 owns the complete strong probe suite. Only this test injects its admission evidence.
    *state.probe_outcome_injector.lock().unwrap() = Some(Default::default());
    let profile=serde_json::from_value(serde_json::json!({"id":"test","display_name":"Test","agent_kind":"codex","credential":{"kind":"api_key","vault_secret_id":"test-key","model_alias":"test","max_concurrent_runs":8},"egress":{"upstream_proxy_id":null,"fail_closed":true},"locale_policy":{"timezone":null,"lang":null},"state":"active"})).unwrap();
    state.profiles.upsert(&profile).unwrap();
    state
}
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the signed physical Mac fixture"]
async fn physical_probe_releases_its_slot_before_business_admission() {
    let root = physical_root();
    let state = physical_state(&root).await;
    *state.probe_outcome_injector.lock().unwrap() = None;
    let result = crate::isolation::refresh(&state, None).await.unwrap();
    assert!(!result.all_mandatory_passed);
    assert!(result.evidence.iter().any(|e| e.probe_id == "P01"
        && !e.passed
        && e.actual.starts_with("positive control verified")));
    assert_eq!(
        crate::session_engine::handle_runs_start(&state, synthetic_request())
            .await
            .unwrap_err()
            .0,
        -32003
    );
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
    *state.l3.hooks.canary.lock().unwrap() = Some(canary.as_bytes().to_vec());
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

async fn workspace_rpc(
    state: &Arc<DaemonState>,
    method: &str,
    params: serde_json::Value,
) -> atomium_protocol::JsonRpcResponse {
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
    let new = slots.claim_retained(&old, VmPhase::Extracting).unwrap();
    assert!(!Arc::ptr_eq(&new, &old));
    assert!(slots.full());
    assert!(slots.claim_retained(&old, VmPhase::Extracting).is_err());
    assert!(slots.claim_retained(&new, VmPhase::Extracting).is_err());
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
        *state.l3.hooks.canary.lock().unwrap() = Some(canary.as_bytes().to_vec());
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
        *state.l3.hooks.canary.lock().unwrap() = Some(canary.as_bytes().to_vec());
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
