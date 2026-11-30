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
    let canary = if std::env::var_os("L3_TEST_STDIN").is_some() {
        let mut value = String::new();
        std::io::stdin().read_line(&mut value).unwrap();
        value.trim_end().to_owned()
    } else {
        atomium_core::EncryptedVault::digest_hex(uuid::Uuid::now_v7().as_bytes())
    };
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
    for _ in 0..MAX_L3_VMS {
        let req=serde_json::from_value(serde_json::json!({"profile_id":"test","program":"/bin/busybox","args":["sh","-c","exec /bin/busybox sleep 600",canary]})).unwrap();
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
