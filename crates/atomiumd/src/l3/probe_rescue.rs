//! Real VM media uses the normal quota, termination journal and recovery path. All broker,
//! approval and run data used by this probe belongs to a fresh private daemon.
use super::*;
use serde_json::{json, Value};

struct Fixture {
    root: std::path::PathBuf,
    state: Arc<DaemonState>,
}

impl Fixture {
    fn new(owner: &DaemonState, cfg: L3VmConfig) -> Result<Self> {
        let root = owner
            .runs_dir
            .join(format!("atomium-rescue-{}", uuid::Uuid::now_v7()));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let result = DaemonState::open_probe(&root);
        let mut private = match result {
            Ok(s) => s.with_l3_linux_vm(cfg),
            Err(e) => {
                fs::remove_dir_all(&root)?;
                return Err(e);
            }
        };
        // Recovery above only scanned the fresh private directory. Each operation below
        // can select only its own newly reserved identity, under the durable daemon journal root.
        private.runs_dir = owner.runs_dir.clone();
        Ok(Self {
            root,
            state: Arc::new(private),
        })
    }

    fn approval(&self, method: &str, params: Value) -> Result<atomium_protocol::JsonRpcResponse> {
        let req = serde_json::from_value(
            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
        )?;
        Ok(tokio::runtime::Handle::current()
            .block_on(crate::dispatch(&req, &self.state))
            .0)
    }

    fn run(
        &self,
        owner: &Arc<DaemonState>,
        cfg: &L3VmConfig,
        manifest: &str,
        expired: bool,
        stage: &mut &'static str,
    ) -> Result<()> {
        let state = &self.state;
        let panic = owner.l3.panic_notice.subscribe();
        let source = self
            .root
            .join(if expired { "expiry-source" } else { "source" });
        fs::create_dir(&source)?;
        fs::write(source.join("marker"), b"baseline")?;
        let ws = state.broker.import_and_record(&source, None, None)?;
        let host = resources::sample(owner)?;
        let reservation = resources::Reservation::new(
            atomium_vm_proto::VmRole::Probe,
            cfg.artifact_disk_budget()?,
        );
        let mut vm = {
            let _gate = owner.spawn_gate.blocking_lock();
            ensure!(!owner.panic_latched.load(Ordering::SeqCst), "owner latched");
            let vm = owner.l3.reserve_resources(
                format!("l3-{}", uuid::Uuid::now_v7()),
                reservation,
                host,
            )?;
            vm.inner.lock().unwrap().probe_media = true;
            owner.l3.phase(&vm, VmPhase::Probing)?;
            state
                .l3
                .entries
                .lock()
                .unwrap()
                .insert(vm.id.clone(), vm.clone());
            vm
        };
        let id = vm.id.clone();
        let dir = owner.runs_dir.join(&id);
        let result = (|| -> Result<()> {
            *stage = "synthetic source boot and stop";
            probe_credentials::register_run(state, &vm, "probe")?;
            state.broker.bind_vm_workspace(&ws, &id, "[]")?;
            supervise(
                state.clone(),
                vm.clone(),
                cfg.clone(),
                manifest.to_owned(),
                Work::RescueSource(ws.clone()),
            )
            .map_err(anyhow::Error::msg)?;
            ensure!(*vm.done.borrow() == Some(true), "source stop unverified");
            let mut j = retained::read_journal(&dir)?;
            ensure!(
                j.probe_media && j.phase == VmPhase::Retained && retained::stopped(&j, &dir),
                "source retention unverified"
            );
            let mut unknown = j.clone();
            unknown.proof = None;
            ensure!(
                !retained::stopped(&unknown, &dir),
                "missing evidence accepted"
            );
            let mut record = state.runs.get(&id)?.context("missing private record")?;
            record.status = TaskStatus::Stopped;
            record.cleanup_verified = true;
            state.runs.upsert(&record)?;
            *stage = "retained lease and read-only extraction";
            {
                let host = resources::sample(owner)?;
                let _gate = owner.spawn_gate.blocking_lock();
                ensure!(
                    !owner.panic_latched.load(Ordering::SeqCst) && !panic.has_changed()?,
                    "probe cancelled"
                );
                let next = owner
                    .l3
                    .claim_retained(&vm, VmPhase::Extracting, Some(host))?;
                next.inner.lock().unwrap().probe_media = true;
                state
                    .l3
                    .entries
                    .lock()
                    .unwrap()
                    .insert(id.clone(), next.clone());
                vm = next;
            }
            ensure!(
                state
                    .l3
                    .claim_retained(&vm, VmPhase::Extracting, Some(host))
                    .is_err(),
                "second lease accepted"
            );
            let disk = dir.join("workspace.ext4");
            use sha2::{Digest, Sha256};
            let digest = if expired {
                None
            } else {
                let mut hash = Sha256::new();
                std::io::copy(&mut File::open(disk)?, &mut hash)?;
                Some(hex::encode(hash.finalize()))
            };
            if expired {
                // Only this private, positively identified, stopped fixture gets an aged lease.
                j.retained_at_ms = Some(now_ms() - retained::TTL_MS);
                j.write(&dir)?;
            }
            let end = Instant::now()
                + if expired {
                    Duration::ZERO
                } else {
                    Duration::from_secs(35)
                };
            let outcome = retained::operate(state, &vm, j, true, end);
            ensure!(
                *vm.done.borrow() == Some(true) && state.l3.get(&id).is_none() && !dir.exists(),
                "extractor slot not retired"
            );
            if expired {
                ensure!(
                    outcome.is_err_and(|e| e.0 == -32012)
                        && state
                            .broker
                            .list_candidates(Some(&ws.workspace_id))?
                            .is_empty(),
                    "expiry did not revoke extraction"
                );
            } else {
                *stage = "crash candidate and three-digest approval";
                let candidate = outcome.map_err(|_| anyhow::anyhow!("extraction failed"))?;
                ensure!(
                    candidate["crash_consistent_only"] == true
                        && candidate["source_disk_sha256"].as_str() == digest.as_deref()
                        && candidate["retained_disk_id"] == id
                        && fs::read(source.join("marker"))? == b"baseline",
                    "candidate or source identity mismatch"
                );
                let approval=self.approval("approvals.request",json!({"candidate_id":candidate["candidate_id"],"candidate_digest":candidate["candidate_digest"]}))?.result.context("approval unavailable")?;
                let denied=self.approval("approvals.resolve",json!({"approved":true,"approval_id":approval["approval_id"],"candidate_digest":candidate["candidate_digest"]}))?;
                ensure!(
                    denied.error.is_some_and(|e| e.code == -32001)
                        && fs::read(source.join("marker"))? == b"baseline",
                    "incomplete approval changed source"
                );
                let approved=self.approval("approvals.resolve",json!({"approved":true,"approval_id":approval["approval_id"],"candidate_digest":candidate["candidate_digest"],
                    "baseline_digest":candidate["baseline_digest"],"patch_digest":candidate["patch_digest"]}))?;
                ensure!(
                    approved.error.is_none() && fs::read(source.join("marker"))? == b"recovered\n",
                    "bound export unverified"
                );
            }
            Ok(())
        })();
        // No recursive removal of VM media here. Retire only with the same host
        // witnesses as a normal retained discard; otherwise hold a quarantined slot.
        if dir.exists() {
            let cleaned = retained::read_journal(&dir)
                .ok()
                .filter(|j| j.probe_media && retained::stopped(j, &dir))
                .is_some_and(|j| {
                    retained::operate(
                        state,
                        &vm,
                        j,
                        false,
                        Instant::now() + Duration::from_secs(4),
                    )
                    .is_ok()
                });
            if !cleaned {
                vm.inner.lock().unwrap().phase = VmPhase::CleanupUnverified;
                vm.done.send_replace(Some(false));
                anyhow::bail!("probe cleanup unverified");
            }
        }
        owner.l3.release(&vm);
        state.l3.release(&vm);
        vm.done.send_replace(Some(true));
        result
    }
}

pub(crate) async fn measure_rescue(
    owner: &Arc<DaemonState>,
    cfg: L3VmConfig,
    manifest: &str,
) -> Result<(), &'static str> {
    let owner = owner.clone();
    let manifest = manifest.to_owned();
    tokio::task::spawn_blocking(move || {
        let fixture =
            Fixture::new(&owner, cfg.clone()).map_err(|_| "private rescue state unavailable")?;
        let mut stage = "synthetic rescue preparation";
        let result = [false, true]
            .into_iter()
            .try_for_each(|expired| fixture.run(&owner, &cfg, &manifest, expired, &mut stage));
        let root = fixture.root.clone();
        drop(fixture);
        fs::remove_dir_all(root).map_err(|_| "private rescue state cleanup failed")?;
        result.map_err(|_| stage)
    })
    .await
    .map_err(|_| "rescue worker failed")?
}
