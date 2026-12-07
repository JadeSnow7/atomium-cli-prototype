//! Host observations happen outside spawn_gate; the registry atomically compares reservations.
use super::*;
use atomium_vm_proto::VmRole;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
pub(super) const GIB: u64 = 1 << 30;
const SAFETY_BYTES: u64 = 8 * GIB;
const MAX_BROWSER_VMS: usize = 2;
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) struct Reservation {
    pub role: VmRole,
    pub disk_bytes: u64,
}
impl Reservation {
    pub fn new(role: VmRole, artifact_bytes: u64) -> Self {
        Self {
            role,
            disk_bytes: GIB + (32 << 20) + artifact_bytes,
        }
    }
    pub fn legacy() -> Self {
        Self::new(VmRole::Heavy, 8 * GIB)
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct HostSample {
    pub runs_available: u64,
    pub broker_available: u64,
    pub total_ram_mib: u64,
    pub swap_used: u64,
    pub pressure: u32,
}
impl HostSample {
    #[cfg(test)]
    pub fn healthy() -> Self {
        Self {
            runs_available: 128 * GIB,
            broker_available: 128 * GIB,
            total_ram_mib: 16384,
            swap_used: 0,
            pressure: 1,
        }
    }
    pub fn memory_cap(self) -> u64 {
        (self.total_ram_mib / 2).min(self.total_ram_mib.saturating_sub(6144))
    }
    pub fn yellow(self) -> bool {
        self.pressure == 1
            && self.available() >= 12 * GIB
            && self.swap_used < 8 * GIB
            && (self.available() < 20 * GIB || self.swap_used >= 6 * GIB)
    }
    fn available(self) -> u64 {
        self.runs_available.min(self.broker_available)
    }
}
#[derive(Debug)]
pub(super) struct Refusal(pub &'static str);
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Refusal {}
impl Refusal {
    pub fn rpc(self) -> RpcErr {
        (
            -32016,
            "L3 host resource admission refused".into(),
            Some(serde_json::json!({"kind":self.0})),
        )
    }
}
#[derive(Default, Debug)]
pub(super) struct ResourceLedger {
    slots: usize,
    memory_mib: u64,
    business_mib: u64,
    disk_bytes: u64,
    extracting: bool,
    heavy_active: bool,
    browser_active: usize,
}
impl ResourceLedger {
    pub fn add(&mut self, reservation: Reservation) {
        self.slots += 1;
        self.disk_bytes = self.disk_bytes.saturating_add(reservation.disk_bytes);
        self.memory_mib += reservation.role.memory_mib();
        if reservation.role.is_business() {
            self.business_mib += reservation.role.memory_mib();
        }
        self.heavy_active |= reservation.role == VmRole::Heavy;
        if reservation.role.is_browser() {
            self.browser_active += 1;
        }
        self.extracting |= reservation.role == VmRole::Extract;
    }
    pub fn observe(
        entries: &HashMap<String, Arc<SandboxInstance>>,
        ignore_startup_probes: bool,
    ) -> Self {
        let mut ledger = Self::default();
        for vm in entries.values() {
            let phase = vm.inner.lock().unwrap().phase;
            if ignore_startup_probes
                && vm.reservation.role == VmRole::Probe
                && matches!(phase, VmPhase::Preparing | VmPhase::Probing)
            {
                continue;
            }
            ledger.slots += 1;
            ledger.disk_bytes = ledger.disk_bytes.saturating_add(vm.reservation.disk_bytes);
            if phase != VmPhase::Retained {
                let memory = vm.reservation.role.memory_mib();
                ledger.memory_mib += memory;
                if vm.reservation.role.is_business() {
                    ledger.business_mib += memory;
                    ledger.heavy_active |= vm.reservation.role == VmRole::Heavy;
                    if vm.reservation.role.is_browser() {
                        ledger.browser_active += 1;
                    }
                }
            }
            ledger.extracting |= phase == VmPhase::Extracting;
        }
        ledger
    }
    pub fn admit(
        &self,
        host: HostSample,
        reservation: Reservation,
        replacing: bool,
    ) -> Result<(), Refusal> {
        let role = reservation.role;
        let extraction = role == VmRole::Extract;
        if !replacing && self.slots >= MAX_L3_VMS {
            return Err(Refusal("vm_slots"));
        }
        if extraction && self.extracting {
            return Err(Refusal("rescue_slot_busy"));
        }
        if !matches!(host.pressure, 1 | 2 | 4) {
            return Err(Refusal("host_resource_unverified"));
        }
        if !extraction && host.pressure != 1 {
            return Err(Refusal("host_memory_pressure"));
        }
        let extra_disk = if replacing { 0 } else { reservation.disk_bytes };
        if host.available()
            < SAFETY_BYTES
                .saturating_add(self.disk_bytes)
                .saturating_add(extra_disk)
        {
            return Err(Refusal("host_disk_capacity"));
        }
        if !extraction && (host.available() < 12 * GIB || host.swap_used >= 8 * GIB) {
            return Err(Refusal("host_resource_orange"));
        }
        if role == VmRole::Heavy
            && self.heavy_active
            && (host.available() < 20 * GIB || host.swap_used >= 6 * GIB)
        {
            return Err(Refusal("heavy_session_yellow"));
        }
        if role.is_browser() && self.browser_active >= MAX_BROWSER_VMS {
            return Err(Refusal("browser_vm_slots"));
        }
        if role.is_browser()
            && self.browser_active >= 1
            && (host.available() < 20 * GIB || host.swap_used >= 6 * GIB)
        {
            return Err(Refusal("browser_session_yellow"));
        }
        let cap = host.memory_cap();
        let role_cap = if extraction {
            cap
        } else {
            cap.saturating_sub(256)
        };
        if self.memory_mib.saturating_add(role.memory_mib()) > role_cap
            || (role.is_business() && self.business_mib + role.memory_mib() > 6144)
        {
            return Err(Refusal("vm_memory_budget"));
        }
        Ok(())
    }
    pub fn check_existing(&self, host: HostSample) -> Result<(), Refusal> {
        if host.available() < SAFETY_BYTES.saturating_add(self.disk_bytes) {
            return Err(Refusal("host_disk_capacity"));
        }
        Ok(())
    }
}
pub(super) fn business_role(profile: &atomium_protocol::IdentityProfile) -> VmRole {
    if profile.agent_kind == "codex" {
        VmRole::Standard
    } else {
        VmRole::Heavy
    }
}
#[cfg(target_os = "macos")]
fn available(path: &Path) -> Result<u64> {
    let file = File::open(path)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    ensure!(
        unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } == 0,
        "host capacity unavailable"
    );
    let stat = unsafe { stat.assume_init() };
    Ok((u128::from(stat.f_bavail) * u128::from(stat.f_frsize)).min(u128::from(u64::MAX)) as u64)
}
#[cfg(target_os = "macos")]
fn sysctl<T: Copy>(key: &std::ffi::CStr) -> Result<T> {
    let mut result = std::mem::MaybeUninit::<T>::uninit();
    let mut size = size_of::<T>();
    ensure!(
        unsafe {
            libc::sysctlbyname(
                key.as_ptr(),
                result.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        } == 0
            && size == size_of::<T>(),
        "host memory observation unavailable"
    );
    Ok(unsafe { result.assume_init() })
}
pub(super) fn sample(state: &DaemonState) -> Result<HostSample> {
    #[cfg(test)]
    if let Some(sample) = *state.l3.resource_sample.lock().unwrap() {
        return Ok(sample);
    }
    #[cfg(target_os = "macos")]
    {
        #[derive(Clone, Copy)]
        #[repr(C)]
        struct SwapUsage {
            total: u64,
            available: u64,
            used: u64,
            page_size: u32,
            encrypted: i32,
        }
        let swap: SwapUsage = sysctl(c"vm.swapusage")?;
        Ok(HostSample {
            runs_available: available(&state.runs_dir)?,
            broker_available: available(state.broker.storage_dir())?,
            total_ram_mib: sysctl::<u64>(c"hw.memsize")? >> 20,
            swap_used: swap.used,
            pressure: sysctl(c"kern.memorystatus_vm_pressure_level")?,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = state;
        anyhow::bail!("host memory observation unavailable")
    }
}
pub(super) async fn sample_async(state: &Arc<DaemonState>) -> Result<HostSample, RpcErr> {
    let state = state.clone();
    tokio::task::spawn_blocking(move || sample(&state))
        .await
        .map_err(|_| Refusal("host_resource_unverified").rpc())?
        .map_err(|_| Refusal("host_resource_unverified").rpc())
}
pub(super) fn recheck(state: &DaemonState, vm: &SandboxInstance) -> Result<()> {
    let host = sample(state).map_err(|_| Refusal("host_resource_unverified"))?;
    if !matches!(host.pressure, 1 | 2 | 4) {
        return Err(Refusal("host_resource_unverified").into());
    }
    if vm.reservation.role != VmRole::Extract && host.pressure != 1 {
        return Err(Refusal("host_memory_pressure").into());
    }
    if vm.reservation.role != VmRole::Extract
        && (host.available() < 12 * GIB || host.swap_used >= 8 * GIB)
    {
        return Err(Refusal("host_resource_orange").into());
    }
    let ledger = ResourceLedger::observe(&state.l3.entries.lock().unwrap(), false);
    ledger.check_existing(host)?;
    Ok(())
}

pub(super) fn start_yellow_gc(state: &Arc<DaemonState>) {
    let state = state.clone();
    tokio::spawn(async move {
        retained::collect_resources(&state).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_checks_both_volumes_pressure_watermarks_and_exact_boundaries() {
        let ledger = ResourceLedger::default();
        let reservation = Reservation::new(VmRole::Standard, 64 << 20);
        let healthy = HostSample::healthy();
        for host in [
            HostSample {
                runs_available: 8 * GIB + reservation.disk_bytes - 1,
                ..healthy
            },
            HostSample {
                broker_available: 8 * GIB + reservation.disk_bytes - 1,
                ..healthy
            },
            HostSample {
                runs_available: 12 * GIB - 1,
                ..healthy
            },
            HostSample {
                swap_used: 8 * GIB,
                ..healthy
            },
        ] {
            assert!(ledger.admit(host, reservation, false).is_err());
        }
        for pressure in [2, 4] {
            assert_eq!(
                ledger
                    .admit(
                        HostSample {
                            pressure,
                            ..healthy
                        },
                        reservation,
                        false
                    )
                    .unwrap_err()
                    .0,
                "host_memory_pressure"
            );
        }
        assert_eq!(
            ledger
                .admit(
                    HostSample {
                        pressure: 0,
                        ..healthy
                    },
                    reservation,
                    false
                )
                .unwrap_err()
                .0,
            "host_resource_unverified"
        );
        assert!(ledger
            .admit(
                HostSample {
                    runs_available: 12 * GIB,
                    broker_available: 12 * GIB,
                    ..healthy
                },
                reservation,
                false
            )
            .is_ok());
        let extract = Reservation::new(VmRole::Extract, 0);
        let exact = 8 * GIB + extract.disk_bytes;
        assert!(ledger
            .admit(
                HostSample {
                    runs_available: exact,
                    broker_available: exact,
                    ..healthy
                },
                extract,
                false
            )
            .is_ok());
        assert_eq!(
            ledger
                .admit(
                    HostSample {
                        broker_available: exact - 1,
                        ..healthy
                    },
                    extract,
                    false
                )
                .unwrap_err()
                .0,
            "host_disk_capacity"
        );
    }

    #[test]
    fn orange_host_allows_only_extraction_for_business_and_probe_roles() {
        let ledger = ResourceLedger::default();
        let healthy = HostSample::healthy();
        for host in [
            HostSample {
                pressure: 2,
                ..healthy
            },
            HostSample {
                swap_used: 8 * GIB,
                ..healthy
            },
            HostSample {
                runs_available: 11 * GIB,
                ..healthy
            },
        ] {
            for role in [
                VmRole::Standard,
                VmRole::Heavy,
                VmRole::BrowserThin,
                VmRole::Probe,
            ] {
                assert!(ledger
                    .admit(host, Reservation::new(role, 0), false)
                    .is_err());
            }
            ledger
                .admit(host, Reservation::new(VmRole::Extract, 0), true)
                .unwrap();
        }
    }

    #[test]
    fn memory_and_yellow_heavy_limits_keep_an_extraction_reserve() {
        let mut ledger = ResourceLedger::default();
        let heavy = Reservation::new(VmRole::Heavy, 0);
        let healthy = HostSample::healthy();
        for _ in 0..4 {
            ledger.admit(healthy, heavy, false).unwrap();
            ledger.add(heavy);
        }
        assert_eq!(
            ledger.admit(healthy, heavy, false).unwrap_err().0,
            "vm_memory_budget"
        );
        let yellow = HostSample {
            swap_used: 6 * GIB,
            ..healthy
        };
        assert_eq!(
            ledger.admit(yellow, heavy, false).unwrap_err().0,
            "heavy_session_yellow"
        );
        let mut ledger = ResourceLedger::default();
        let smaller = HostSample {
            total_ram_mib: 8192,
            ..healthy
        };
        for _ in 0..7 {
            ledger.add(Reservation::new(VmRole::Probe, 0));
        }
        assert_eq!(
            ledger
                .admit(smaller, Reservation::new(VmRole::Probe, 0), false)
                .unwrap_err()
                .0,
            "vm_memory_budget"
        );
        assert!(ledger
            .admit(
                HostSample {
                    pressure: 4,
                    ..smaller
                },
                Reservation::new(VmRole::Extract, 0),
                true
            )
            .is_ok());
    }

    #[test]
    fn startup_probes_are_waitable_but_actual_reservations_stay_strict() {
        let lifecycle = Lifecycle::default();
        let (done, receiver) = watch::channel(false);
        lifecycle.startup.set(receiver).unwrap();
        let host = HostSample::healthy();
        let mut slots = Vec::new();
        for n in 0..8 {
            let vm = lifecycle
                .reserve_resources(
                    format!("probe-{n}"),
                    Reservation::new(VmRole::Probe, 0),
                    host,
                )
                .unwrap();
            lifecycle.phase(&vm, VmPhase::Probing).unwrap();
            slots.push(vm);
        }
        let business = Reservation::new(VmRole::Standard, 0);
        assert!(!lifecycle.full());
        lifecycle.check_resources(host, business, 1).unwrap();
        assert_eq!(
            lifecycle
                .reserve_resources("business".into(), business, host)
                .err()
                .unwrap()
                .0,
            "vm_slots"
        );
        done.send_replace(true);
        assert!(lifecycle.full());
        assert_eq!(
            lifecycle.check_resources(host, business, 1).unwrap_err().0,
            "vm_slots"
        );
        for vm in slots {
            lifecycle.release(&vm);
        }
        let vm = lifecycle
            .reserve_resources("business".into(), business, host)
            .unwrap();
        lifecycle.release(&vm);
        assert_eq!(
            ResourceLedger::observe(&lifecycle.entries.lock().unwrap(), false).memory_mib,
            0
        );
    }

    #[test]
    fn retained_slots_hold_disk_and_quarantine_holds_the_entire_reservation() {
        let lifecycle = Lifecycle::default();
        let host = HostSample::healthy();
        let reservation = Reservation::new(VmRole::Heavy, 500 << 20);
        let vm = lifecycle
            .reserve_resources("retained".into(), reservation, host)
            .unwrap();
        vm.inner.lock().unwrap().phase = VmPhase::Retained;
        let retained = ResourceLedger::observe(&lifecycle.entries.lock().unwrap(), false);
        assert_eq!(retained.memory_mib, 0);
        assert_eq!(retained.disk_bytes, reservation.disk_bytes);
        let extracted = lifecycle
            .claim_retained(&vm, VmPhase::Extracting, Some(host))
            .unwrap();
        assert_eq!(extracted.reservation.role, VmRole::Extract);
        assert_eq!(extracted.reservation.disk_bytes, reservation.disk_bytes);
        let ledger = ResourceLedger::observe(&lifecycle.entries.lock().unwrap(), false);
        assert_eq!(ledger.slots, 1);
        assert_eq!(ledger.memory_mib, 256);
        assert_eq!(
            ledger
                .admit(host, Reservation::new(VmRole::Extract, 0), true)
                .unwrap_err()
                .0,
            "rescue_slot_busy"
        );
        extracted.inner.lock().unwrap().phase = VmPhase::CleanupUnverified;
        let quarantined = ResourceLedger::observe(&lifecycle.entries.lock().unwrap(), false);
        assert_eq!(quarantined.memory_mib, 256);
        assert_eq!(quarantined.disk_bytes, reservation.disk_bytes);
    }

    #[test]
    fn browser_thin_ledger_enforces_soft_cap_yellow_throttle_shared_slots_and_rescue_reserve() {
        let healthy = HostSample::healthy();
        let browser = Reservation::new(VmRole::BrowserThin, 256 << 20);
        let heavy = Reservation::new(VmRole::Heavy, 0);
        let standard = Reservation::new(VmRole::Standard, 0);

        // Two BrowserThin VMs (4096 MiB) fit with one Heavy (1536 MiB) and one Standard (512 MiB) = 6144 MiB.
        let mut ledger = ResourceLedger::default();
        ledger.admit(healthy, browser, false).unwrap();
        ledger.add(browser);
        ledger.admit(healthy, browser, false).unwrap();
        ledger.add(browser);
        // Third BrowserThin hits the default 2-browser soft cap even while business memory would allow 6144 MiB.
        assert_eq!(
            ledger.admit(healthy, browser, false).unwrap_err().0,
            "browser_vm_slots"
        );
        ledger.admit(healthy, heavy, false).unwrap();
        ledger.add(heavy);
        ledger.admit(healthy, standard, false).unwrap();
        ledger.add(standard);
        assert_eq!(ledger.business_mib, 6144);
        assert_eq!(
            ledger.admit(healthy, standard, false).unwrap_err().0,
            "vm_memory_budget"
        );
        // Extraction remains admissible using the reserved 256 MiB rescue budget even under critical pressure.
        ledger
            .admit(
                HostSample {
                    pressure: 4,
                    ..healthy
                },
                Reservation::new(VmRole::Extract, 0),
                true,
            )
            .unwrap();

        // Yellow watermark caps BrowserThin to one active VM.
        let mut yellow_ledger = ResourceLedger::default();
        let yellow = HostSample {
            swap_used: 6 * GIB,
            ..healthy
        };
        yellow_ledger.admit(yellow, browser, false).unwrap();
        yellow_ledger.add(browser);
        assert_eq!(
            yellow_ledger.admit(yellow, browser, false).unwrap_err().0,
            "browser_session_yellow"
        );

        // BrowserThin shares the global 8-slot hard limit and releases memory + browser cap when Retained.
        let lifecycle = Lifecycle::default();
        let mut active = Vec::new();
        for i in 0..2 {
            active.push(
                lifecycle
                    .reserve_resources(format!("browser-{i}"), browser, healthy)
                    .unwrap(),
            );
        }
        for i in 0..4 {
            active.push(
                lifecycle
                    .reserve_resources(format!("std-{i}"), standard, healthy)
                    .unwrap(),
            );
        }
        for i in 0..2 {
            let vm = lifecycle
                .reserve_resources(
                    format!("retained-{i}"),
                    Reservation::new(VmRole::Probe, 0),
                    healthy,
                )
                .unwrap();
            vm.inner.lock().unwrap().phase = VmPhase::Retained;
            active.push(vm);
        }
        assert_eq!(
            lifecycle
                .reserve_resources("ninth".into(), Reservation::new(VmRole::Probe, 0), healthy)
                .err()
                .unwrap()
                .0,
            "vm_slots"
        );
        // Marking one BrowserThin Retained frees its 2048 MiB and browser_active slot, keeping its disk & VM slot.
        active[0].inner.lock().unwrap().phase = VmPhase::Retained;
        let observed = ResourceLedger::observe(&lifecycle.entries.lock().unwrap(), false);
        assert_eq!(observed.slots, 8);
        assert_eq!(observed.browser_active, 1);
        assert_eq!(observed.memory_mib, 2048 + 4 * 512);
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::*;

    #[tokio::test]
    async fn late_resource_refusal_releases_profile_workspace_and_vm_without_a_run_record() {
        let root = crate::l3_tests::private_root();
        let manifest = crate::l3_tests::synthetic_manifest(&root);
        let state = crate::l3_tests::fixture_state(&root, manifest);
        let cfg = state.l3_config().unwrap().clone();
        let host = HostSample::healthy();
        let vm = state
            .l3
            .reserve_resources(
                format!("l3-{}", uuid::Uuid::now_v7()),
                Reservation::new(VmRole::Standard, cfg.artifact_disk_budget().unwrap()),
                host,
            )
            .unwrap();
        let id = vm.id.clone();
        let profile = state.profiles.get("test").unwrap().unwrap();
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("marker"), b"baseline").unwrap();
        let snapshot = state.broker.import_and_record(&source, None, None).unwrap();
        let mut request = serde_json::from_value(serde_json::json!({"profile_id":"test", "program":"/bin/true", "workspace_id":snapshot.workspace_id})).unwrap();
        let credentials =
            Credentials::prepare(&state, &vm, "session-test".into(), &profile, &mut request)
                .unwrap();
        let writer = workspace::Writer::reserve(&state, &vm, &snapshot.workspace_id)
            .await
            .unwrap();
        assert!(!state.leases.list_active_leases().unwrap().is_empty());
        let record = serde_json::from_value(serde_json::json!({
            "session_id":"session-test", "run_id":id, "profile_id":"test", "agent_kind":"codex",
            "program":"sha256:fixture", "args":[], "status":"prepared", "cleanup_verified":false,
            "token_refreshed":false, "created_at_ms":now_ms(), "updated_at_ms":now_ms()
        }))
        .unwrap();
        let (started, receipt) = oneshot::channel();
        *state.l3.resource_sample.lock().unwrap() = Some(HostSample {
            pressure: 2,
            ..host
        });
        let worker_state = state.clone();
        tokio::task::spawn_blocking(move || {
            supervise(
                worker_state,
                vm,
                cfg,
                "fixture-manifest".into(),
                Work::Business(Box::new(Run {
                    profile,
                    credentials,
                    workspace: Some(writer),
                    request,
                    record,
                    started: Some(started),
                })),
            )
        })
        .await
        .unwrap()
        .unwrap_err();
        let error = receipt.await.unwrap().unwrap_err();
        assert_eq!(error.0, -32016);
        assert_eq!(error.2.unwrap()["kind"], "host_memory_pressure");
        assert!(state.leases.list_active_leases().unwrap().is_empty());
        assert!(state.runs.list().unwrap().is_empty());
        assert!(state.l3.get(&id).is_none());
        assert_eq!(fs::read_dir(&state.runs_dir).unwrap().count(), 0);
        assert!(!state
            .broker
            .vm_binding_matches(&snapshot.workspace_id, &id, &snapshot.baseline_digest)
            .unwrap());
        assert!(Path::new(&snapshot.baseline_dir).is_dir());
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod quarantine_tests {
    use super::*;

    #[tokio::test]
    async fn expired_cleanup_unverified_media_survives_gc_and_recovery_keeps_its_budget() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = crate::l3_tests::private_root();
        let mut state = DaemonState::open(&root.join("state.sqlite")).unwrap();
        let id = format!("l3-{}", uuid::Uuid::now_v7());
        let dir = state.runs_dir.join(&id);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("workspace.ext4"), b"preserved").unwrap();
        let meta = fs::metadata(dir.join("workspace.ext4")).unwrap();
        let journal = serde_json::json!({
            "reservation":{"role":"heavy","disk_bytes":2*GIB},
            "generation":1,"helper":null,"xpc":null,"disk":[meta.dev(),meta.ino(),meta.len()],
            "boot_permitted":true,"phase":"CleanupUnverified","retain":true,"proof":null,
            "retained_at_ms":1,"created_at_ms":1
        });
        fs::write(
            dir.join("lease.json"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        fs::set_permissions(dir.join("lease.json"), fs::Permissions::from_mode(0o600)).unwrap();
        state.l3 =
            recover_at(&state.runs_dir, &state.runs, &state.broker, false, now_ms()).unwrap();
        let state = Arc::new(state);
        retained::reap_expired(&state).await;
        assert_eq!(fs::read(dir.join("workspace.ext4")).unwrap(), b"preserved");
        let ledger = ResourceLedger::observe(&state.l3.entries.lock().unwrap(), false);
        assert_eq!(ledger.slots, 1);
        assert_eq!(ledger.memory_mib, 1536);
        assert_eq!(ledger.disk_bytes, 2 * GIB);
        assert!(state.l3.get(&id).unwrap().quarantined());
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}
