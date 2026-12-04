//! Only probe handles are registered in the private daemon on which the panic RPC runs.
use super::*;
use atomium_protocol::RunStartRequest;
use std::path::PathBuf;

struct Cohort {
    root: Option<PathBuf>,
    control: Arc<DaemonState>,
    owner: Arc<DaemonState>,
    slots: Vec<Arc<SandboxInstance>>,
    workers: tokio::task::JoinSet<()>,
    started: usize,
}

impl Cohort {
    async fn reserve(owner: &Arc<DaemonState>, config: &L3VmConfig, count: usize) -> Result<Self> {
        let host = resources::sample_async(owner)
            .await
            .map_err(|_| anyhow::anyhow!("host resources unavailable"))?;
        let reservation = resources::Reservation::new(
            atomium_vm_proto::VmRole::Probe,
            config.artifact_disk_budget()?,
        );
        {
            let _gate = owner.spawn_gate.lock().await;
            owner.l3.check_resources(host, reservation, count)?;
        }
        // External media cannot supply the system APFS container's swap headroom.
        atomium_runtime::l3::check_workspace_capacity(Path::new("/tmp"), 8 << 30)?;
        let root = owner
            .runs_dir
            .join(format!("atomium-lifecycle-{}", uuid::Uuid::now_v7()));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let control = match DaemonState::open_probe(&root) {
            Ok(state) => Arc::new(state.with_l3_linux_vm(config.clone())),
            Err(error) => {
                fs::remove_dir_all(&root)?;
                return Err(error);
            }
        };
        let mut cohort = Self {
            root: Some(root),
            control,
            owner: owner.clone(),
            slots: vec![],
            workers: Default::default(),
            started: 0,
        };
        let _gate = owner.spawn_gate.lock().await;
        ensure!(
            !owner.panic_latched.load(Ordering::SeqCst)
                && owner.l3.entries.lock().unwrap().len() + count <= MAX_L3_VMS,
            "eight probe slots unavailable"
        );
        for _ in 0..count {
            let vm = owner.l3.reserve_resources(
                format!("l3-{}", uuid::Uuid::now_v7()),
                reservation,
                host,
            )?;
            owner.l3.phase(&vm, VmPhase::Probing)?;
            cohort
                .control
                .l3
                .entries
                .lock()
                .unwrap()
                .insert(vm.id.clone(), vm.clone());
            cohort.slots.push(vm);
        }
        Ok(cohort)
    }

    async fn finish(&mut self) -> Result<(), &'static str> {
        for vm in &self.slots[..self.started] {
            if vm.done.borrow().is_none() {
                vm.stop(false, Instant::now() + Duration::from_secs(4));
            }
        }
        while let Some(done) = self.workers.join_next().await {
            done.map_err(|_| "probe worker failed")?;
        }
        fs::remove_dir_all(self.root.as_ref().expect("private probe state"))
            .map_err(|_| "private probe state cleanup failed")?;
        self.root.take();
        Ok(())
    }
    async fn run(&mut self, cfg: L3VmConfig, manifest: &str) -> Result<()> {
        for (i, vm) in self.slots.iter().enumerate() {
            let (ready, started) = oneshot::channel();
            let (owner, vm, config, identity) = (
                self.owner.clone(),
                vm.clone(),
                cfg.clone(),
                manifest.to_owned(),
            );
            self.workers.spawn_blocking(move || {
                let _ = supervise(
                    owner,
                    vm,
                    config,
                    identity,
                    Work::Lifecycle {
                        ready,
                        cancel_before_agent: i + 1 == MAX_L3_VMS,
                    },
                );
            });
            self.started += 1;
            tokio::time::timeout(Duration::from_secs(20), started).await??;
        }
        let request: RunStartRequest = serde_json::from_value(
            serde_json::json!({"profile_id":"unconfigured","program":"true"}),
        )?;
        // This call is confined to the isolated registry and cannot invoke a user program.
        ensure!(
            Box::pin(crate::session_engine::handle_runs_start(
                &self.control,
                request.clone()
            ))
            .await
            .is_err_and(|e| e.0 == -32016),
            "full quota unverified"
        );
        let start = Instant::now();
        let report = crate::panic_control::panic_at(&self.control, None, start)
            .await
            .map_err(|_| anyhow::anyhow!("isolated panic failed"))?;
        let elapsed = start.elapsed();
        let mut expected: Vec<_> = self.slots.iter().map(|vm| vm.id.clone()).collect();
        expected.sort();
        ensure!(
            elapsed <= Duration::from_secs(5)
                && report.latched
                && report.cleanup_unverified.is_empty()
                && report.stopped_runs == expected,
            "panic witnesses incomplete"
        );
        ensure!(
            Box::pin(crate::session_engine::handle_runs_start(
                &self.control,
                request
            ))
            .await
            .is_err_and(|e| e.0 == -32002),
            "panic latch unverified"
        );
        while let Some(result) = self.workers.join_next().await {
            result?;
        }
        ensure!(
            self.slots.iter().all(|vm| *vm.done.borrow() == Some(true)
                && self.owner.l3.get(&vm.id).is_none()
                && !self.owner.runs_dir.join(&vm.id).exists()),
            "probe resources retained"
        );
        // Withhold both witnesses on an isolated reservation. The registry must retain it
        // and refuse disk reuse even though no helper was launched for this negative control.
        for vm in &self.slots {
            self.control.l3.release(vm);
        }
        let host = resources::sample_async(&self.control)
            .await
            .map_err(|_| anyhow::anyhow!("host resources unavailable"))?;
        let unknown = self.control.l3.reserve_resources(
            format!("l3-{}", uuid::Uuid::now_v7()),
            resources::Reservation::new(atomium_vm_proto::VmRole::Probe, 0),
            host,
        )?;
        ensure!(
            !unknown.enforce_stop(Instant::now()).await
                && unknown.quarantined()
                && self
                    .control
                    .l3
                    .claim_retained(&unknown, VmPhase::Extracting, Some(host))
                    .is_err()
                && self.control.l3.get(&unknown.id).is_some(),
            "missing witnesses did not quarantine slot"
        );
        self.control.l3.release(&unknown);
        Ok(())
    }
}

impl Drop for Cohort {
    fn drop(&mut self) {
        // The real supervisor owns the durable journal and slot until both termination witnesses exist.
        for (idx, vm) in self.slots.iter().enumerate() {
            if idx >= self.started {
                self.owner.l3.release(vm);
                vm.done.send_replace(Some(true));
            } else if vm.done.borrow().is_none() {
                vm.stop(false, Instant::now() + Duration::from_secs(4));
            }
        }
        self.workers.detach_all();
        // This directory contains only synthetic control-plane state, never VM media.
        if self
            .root
            .take()
            .is_some_and(|root| fs::remove_dir_all(root).is_err())
        {
            tracing::error!("probe control directory cleanup failed");
        }
    }
}

pub(crate) async fn measure_lifecycle(
    owner: &Arc<DaemonState>,
    cfg: L3VmConfig,
    manifest: &str,
) -> Result<(), &'static str> {
    // Eight simultaneous VZ instances are a distinct load. Refuse without reserving if host pressure is elevated.
    #[cfg(target_os = "macos")]
    {
        let mut level = 0i32;
        let mut n = size_of_val(&level);
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.memorystatus_vm_pressure_level".as_ptr(),
                (&mut level as *mut i32).cast(),
                &mut n,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || n != size_of_val(&level) || level != 1 {
            return Err("host memory pressure prevents eight-VM probe");
        }
    }
    if !cfg!(target_os = "macos") {
        return Err("VZ unavailable");
    }
    let mut cohort = Cohort::reserve(owner, &cfg, MAX_L3_VMS)
        .await
        .map_err(|_| "eight probe slots unavailable")?;
    let result = cohort.run(cfg, manifest).await;
    cohort.finish().await?;
    result.map_err(|_| "lifecycle controls or termination evidence incomplete")
}

pub(super) struct PairMember {
    shared: Arc<DaemonState>,
    own: String,
    peer: String,
    first: bool,
    ready: oneshot::Sender<()>,
    start: std::sync::mpsc::Receiver<()>,
    observed: oneshot::Sender<()>,
}

impl PairMember {
    pub(super) fn install(
        &self,
        dir: &Path,
        vm: &Arc<SandboxInstance>,
    ) -> Result<probe_services::Control> {
        probe_credentials::register_run(&self.shared, vm, &self.own)?;
        let services =
            probe_services::Control::shared(dir, self.shared.clone(), vm, self.own.clone(), None)?;
        let grant = serde_json::from_value(
            serde_json::json!({"session_id":self.own,"portal":"url.open","mode":"allow","uses_left":1,
            "expires_at_ms":now_ms()+60000,"scope":{"portal":"url.open","host":"example.com","path_prefix":format!("/{}",self.own),
            "query":{"allowed_keys":[],"pinned":[]}}}),
        )?;
        tokio::runtime::Handle::current()
            .block_on(crate::portal::create(&self.shared, grant))
            .map_err(|_| anyhow::anyhow!("probe grant refused"))?;
        Ok(services)
    }

    pub(super) fn check(
        self,
        vm: &Arc<SandboxInstance>,
        host: &mut L3LinuxVmBackend,
        control: &probe_services::Control,
    ) -> Result<()> {
        use atomium_vm_proto::{CanaryKind, GuestToHost, HostToGuest};
        self.ready
            .send(())
            .map_err(|_| anyhow::anyhow!("pair cancelled"))?;
        self.start.recv_timeout(Duration::from_secs(20))?;
        let kind = if self.first {
            CanaryKind::PairExhaust
        } else {
            CanaryKind::PairRead
        };
        ensure!(
            host.guest(
                vm,
                HostToGuest::Canary {
                    kind,
                    nonce: self.peer.clone()
                },
                Instant::now() + Duration::from_secs(6)
            )? == GuestToHost::Ok,
            "session binding or per-session quota failed"
        );
        if self.first {
            let origin = control.origin.clone();
            let stopped = vm.clone();
            let mut observe = tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, AsyncReadExt};
                let mut stream = tokio::io::BufReader::new(origin.accept().await?);
                let mut head = String::new();
                for _ in 0..64 {
                    ensure!(
                        stream.read_line(&mut head).await? > 0 && head.len() < 8192,
                        "incomplete held stream"
                    );
                    if head.ends_with("\r\n\r\n") {
                        break;
                    }
                }
                ensure!(
                    head.starts_with("GET /hold HTTP/1.1\r\n") && head.ends_with("\r\n\r\n"),
                    "wrong fixture stream"
                );
                stopped.stop(false, Instant::now() + Duration::from_secs(4));
                let result = stream.read(&mut [0]).await;
                ensure!(
                    matches!(result, Ok(0))
                        || result.is_err_and(|e| matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
                        )),
                    "stopped stream remained"
                );
                Ok::<(), anyhow::Error>(())
            });
            let end = Instant::now() + Duration::from_secs(6);
            let receipt = host.guest(
                vm,
                HostToGuest::Canary {
                    kind: CanaryKind::GatewayRevoke,
                    nonce: self.own,
                },
                end,
            );
            let observed = tokio::runtime::Handle::current()
                .block_on(tokio::time::timeout_at(end.into(), &mut observe));
            observe.abort();
            observed???;
            ensure!(
                vm.revoked() && (receipt.is_err() || matches!(receipt, Ok(GuestToHost::Ok))),
                "generation still active"
            );
        }
        self.observed
            .send(())
            .map_err(|_| anyhow::anyhow!("pair cancelled"))
    }
}

pub(crate) async fn measure_pair(
    owner: &Arc<DaemonState>,
    cfg: L3VmConfig,
    manifest: &str,
) -> Result<(), &'static str> {
    let mut cohort = Cohort::reserve(owner, &cfg, 2)
        .await
        .map_err(|_| "two probe slots unavailable")?;
    let names = [
        hex::encode(rand::random::<[u8; 16]>()),
        hex::encode(rand::random::<[u8; 16]>()),
    ];
    let result = async {
        ensure!(names[0] != names[1], "session nonce collision");
        let mut phases = vec![];
        for (i, vm) in cohort.slots.iter().enumerate() {
            let (ready, booted) = oneshot::channel();
            let (begin, start) = std::sync::mpsc::channel();
            let (observed, done) = oneshot::channel();
            let member = PairMember {
                shared: cohort.control.clone(),
                own: names[i].clone(),
                peer: names[1 - i].clone(),
                first: i == 0,
                ready,
                start,
                observed,
            };
            let (state, vm, config, identity) =
                (owner.clone(), vm.clone(), cfg.clone(), manifest.to_owned());
            cohort.workers.spawn_blocking(move || {
                let _ = supervise(state, vm, config, identity, Work::Pair(member));
            });
            cohort.started += 1;
            phases.push((begin, done));
            tokio::time::timeout(Duration::from_secs(15), booted).await??;
        }
        for (i, (begin, done)) in phases.into_iter().enumerate() {
            begin.send(())?;
            tokio::time::timeout(Duration::from_secs(10), done).await??;
            ensure!(
                cohort.slots[i]
                    .wait(Instant::now() + Duration::from_secs(5))
                    .await,
                "probe termination unverified"
            );
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    cohort.finish().await?;
    result.map_err(|_| "paired session or stream closure unverified")
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    #[tokio::test]
    async fn orange_host_refuses_p11_before_reservation_and_again_before_media_preparation() {
        let root = crate::l3_tests::private_root();
        let cfg = L3VmConfig::from_manifest(crate::l3_tests::synthetic_manifest(&root));
        let state = crate::l3_tests::fixture_state(&root, root.join("artifacts/manifest.json"));
        let healthy = resources::HostSample::healthy();
        for host in [
            resources::HostSample {
                pressure: 2,
                ..healthy
            },
            resources::HostSample {
                swap_used: 8 << 30,
                ..healthy
            },
            resources::HostSample {
                runs_available: (12 << 30) - 1,
                ..healthy
            },
        ] {
            *state.l3.resource_sample.lock().unwrap() = Some(host);
            assert!(Cohort::reserve(&state, &cfg, MAX_L3_VMS).await.is_err());
            assert!(state.l3.entries.lock().unwrap().is_empty());
            assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);
        }
        let reservation = resources::Reservation::new(
            atomium_vm_proto::VmRole::Probe,
            cfg.artifact_disk_budget().unwrap(),
        );
        let mut slots = Vec::new();
        for _ in 0..MAX_L3_VMS {
            let vm = state
                .l3
                .reserve_resources(format!("l3-{}", uuid::Uuid::now_v7()), reservation, healthy)
                .unwrap();
            state.l3.phase(&vm, VmPhase::Probing).unwrap();
            slots.push(vm);
        }
        let late_samples = [
            resources::HostSample {
                pressure: 2,
                ..healthy
            },
            resources::HostSample {
                swap_used: 8 << 30,
                ..healthy
            },
            resources::HostSample {
                runs_available: (12 << 30) - 1,
                ..healthy
            },
        ];
        for (index, vm) in slots.into_iter().enumerate() {
            *state.l3.resource_sample.lock().unwrap() =
                Some(late_samples[index % late_samples.len()]);
            let daemon = state.clone();
            let config = cfg.clone();
            let slot = vm.clone();
            let (ready, observed) = oneshot::channel();
            assert!(tokio::task::spawn_blocking(move || supervise(
                daemon,
                slot,
                config,
                "unused".into(),
                Work::Lifecycle {
                    ready,
                    cancel_before_agent: false
                }
            ))
            .await
            .unwrap()
            .is_err());
            assert!(observed.await.is_err());
            assert_eq!(*vm.done.borrow(), Some(true));
        }
        assert!(state.l3.entries.lock().unwrap().is_empty());
        assert!(state.runs.list().unwrap().is_empty());
        assert!(state.leases.list_active_leases().unwrap().is_empty());
        assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}
