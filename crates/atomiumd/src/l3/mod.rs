//! VM leases outlive a control connection and survive a daemon restart.
mod channel;
mod credentials;
mod host;
mod probe_credentials;
mod probe_fds;
mod probe_lifecycle;
mod probe_rescue;
pub(crate) use probe_lifecycle::{measure_lifecycle, measure_pair};
pub(crate) use probe_rescue::measure_rescue;
mod probe_services;
mod probes;
pub(crate) mod resources;
mod retained;
mod workspace;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use retained::reap_expired;
pub(crate) use retained::{retained_rpc, start_reaper};
pub(crate) use workspace::freeze_l3;

use crate::{
    rpc::RpcErr,
    state::{now_ms, DaemonState},
};
use anyhow::{ensure, Context, Result};
use atomium_protocol::{RunRecord, RunStartRequest, TaskStatus};
use atomium_runtime::L3VmConfig;
use credentials::{Credentials, Services};
use host::{Identity, L3LinuxVmBackend};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Write,
    net::Shutdown,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::Path,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch};

pub(crate) const MAX_L3_VMS: usize = 8;
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum VmPhase {
    Preparing,
    Probing,
    Running,
    Extracting,
    Finalizing,
    CleanupUnverified,
    Retained,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct Termination {
    generation: u64,
    group_empty: bool,
    vz_stopped: bool,
}
impl Termination {
    pub fn new(generation: u64, group_empty: bool, vz_stopped: bool) -> Self {
        Self {
            generation,
            group_empty,
            vz_stopped,
        }
    }
    pub fn verified(&self, generation: u64) -> bool {
        self.generation == generation && self.group_empty && self.vz_stopped
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Journal {
    #[serde(default)]
    reservation: Option<resources::Reservation>,
    #[serde(default)]
    probe_media: bool,
    #[serde(default)]
    created_at_ms: Option<i64>,
    #[serde(default)]
    credential_guard_committed: Option<bool>,
    #[serde(default)]
    workspace_id: Option<String>,
    #[serde(default)]
    baseline_digest: Option<String>,
    #[serde(default)]
    manifest: Option<String>,
    #[serde(default)]
    disk_generation: Option<u64>,
    #[serde(default)]
    original: Option<Box<Journal>>,
    #[serde(default)]
    last_generation: Option<u64>,
    generation: u64,
    helper: Option<Identity>,
    xpc: Option<Identity>,
    disk: Option<(u64, u64, u64)>,
    boot_permitted: bool,
    phase: VmPhase,
    retain: bool,
    proof: Option<Termination>,
    retained_at_ms: Option<i64>,
}
impl Journal {
    fn restore_retention_start(&mut self, bound: i64) {
        let bound = self
            .created_at_ms
            .map_or(bound, |created| created.min(bound));
        self.retained_at_ms.get_or_insert(bound);
        if let Some(original) = self.original.as_mut() {
            original.restore_retention_start(bound);
        }
    }

    fn write(&self, dir: &Path) -> Result<()> {
        let tmp = dir.join("lease.tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&tmp)?;
        serde_json::to_writer(&mut f, self)?;
        f.flush()?;
        f.sync_all()?;
        fs::rename(tmp, dir.join("lease.json"))?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    fn disk_matches(&self, dir: &Path) -> bool {
        fs::symlink_metadata(dir.join("workspace.ext4")).is_ok_and(|m| {
            m.is_file()
                && m.nlink() == 1
                && m.uid() == unsafe { libc::geteuid() }
                && m.len() <= 1 << 30
                && self.disk == Some((m.dev(), m.ino(), m.len()))
        })
    }
}
struct Inner {
    probe_media: bool,
    phase: VmPhase,
    stop: Option<(bool, Instant)>,
    stopped_at_ms: Option<i64>,
    workspace_id: Option<String>,
    freeze: Option<atomium_protocol::WorkspaceImportLimits>,
    streams: HashMap<u64, (atomium_vm_proto::Purpose, UnixStream)>,
    closed_portals: u32,
    helper: Option<(
        Identity,
        Arc<Mutex<atomium_runtime::SandboxInstance<std::process::Child>>>,
    )>,
}
pub(crate) struct SandboxInstance {
    reservation: resources::Reservation,
    id: String,
    generation: u64,
    inner: Mutex<Inner>,
    services: Mutex<Option<Arc<Services>>>,
    service_stop: watch::Sender<bool>,
    stopping: tokio::sync::Notify,
    pub(super) done: watch::Sender<Option<bool>>,
}
impl SandboxInstance {
    fn new(
        id: String,
        generation: u64,
        phase: VmPhase,
        reservation: resources::Reservation,
    ) -> Self {
        Self {
            reservation,
            id,
            generation,
            inner: Mutex::new(Inner {
                probe_media: false,
                phase,
                stop: None,
                stopped_at_ms: None,
                workspace_id: None,
                freeze: None,
                streams: HashMap::new(),
                closed_portals: 0,
                helper: None,
            }),
            services: Default::default(),
            service_stop: watch::channel(false).0,
            stopping: tokio::sync::Notify::new(),
            done: watch::channel(None).0,
        }
    }
    pub(crate) fn admit<T>(&self, f: impl FnOnce() -> T) -> Result<T> {
        let guard = self.inner.lock().unwrap();
        ensure!(
            guard.stop.is_none()
                && !matches!(
                    guard.phase,
                    VmPhase::CleanupUnverified | VmPhase::Retained | VmPhase::Finalizing
                ),
            "generation revoked"
        );
        Ok(f())
    }
    fn disable_services(&self) {
        self.service_stop.send_replace(true);
        self.services.lock().unwrap().take();
    }
    fn freeze_requested(&self) -> bool {
        self.inner.lock().unwrap().freeze.is_some()
    }
    fn permit<'a>(
        &self,
        state: &'a DaemonState,
    ) -> std::io::Result<tokio::sync::MutexGuard<'a, ()>> {
        let gate = state.spawn_gate.blocking_lock();
        let inner = self.inner.lock().unwrap();
        if inner.stop.is_some()
            || (state.panic_latched.load(Ordering::SeqCst) && inner.phase != VmPhase::Extracting)
        {
            return Err(std::io::Error::other("VM generation revoked"));
        }
        Ok(gate)
    }
    fn track(
        &self,
        id: u64,
        purpose: atomium_vm_proto::Purpose,
        stream: &UnixStream,
    ) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        ensure!(inner.stop.is_none(), "generation revoked");
        ensure!(!inner.streams.contains_key(&id), "duplicate stream");
        inner.streams.insert(id, (purpose, stream.try_clone()?));
        Ok(())
    }
    fn untrack(&self, id: u64) {
        self.inner.lock().unwrap().streams.remove(&id);
    }
    pub(super) fn revoked(&self) -> bool {
        self.inner.lock().unwrap().stop.is_some()
    }
    pub(super) fn stop(&self, panic: bool, deadline: Instant) {
        let mut inner = self.inner.lock().unwrap();
        if matches!(inner.phase, VmPhase::Retained | VmPhase::Finalizing) {
            return;
        }
        let (keep, end) = inner.stop.unwrap_or((false, deadline));
        if inner.stop.is_none() {
            inner.closed_portals = inner
                .streams
                .values()
                .filter(|(p, _)| *p == atomium_vm_proto::Purpose::Portal)
                .count() as u32;
        }
        inner.stopped_at_ms.get_or_insert_with(now_ms);
        inner.stop = Some((keep || panic, end.min(deadline)));
        drop(inner);
        self.disable_services();
        self.close_streams();
        self.stopping.notify_one();
    }
    pub(crate) fn closed_portals(&self) -> u32 {
        self.inner.lock().unwrap().closed_portals
    }
    fn close_streams(&self) {
        let inner = self.inner.lock().unwrap();
        for (_, stream) in inner.streams.values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
    #[cfg(test)]
    pub(crate) fn revoke(&self) {
        self.stop(false, Instant::now() + Duration::from_secs(4))
    }
    pub(super) async fn enforce_stop(&self, end: Instant) -> bool {
        self.close_streams();
        let grace = (Instant::now() + Duration::from_secs(2)).min(end);
        if self.wait(grace).await {
            return true;
        }
        let helper = self.inner.lock().unwrap().helper.clone();
        if let Some((identity, child)) = helper {
            let mut owned = child.lock().unwrap();
            if matches!(owned.child.try_wait(), Ok(None))
                && identity.alive()
                && unsafe { libc::getpgid(identity.pid) } == identity.pid
            {
                unsafe {
                    libc::kill(-identity.pid, libc::SIGKILL);
                }
            }
        }
        let verified = self.wait(end).await;
        if !verified && self.done.borrow().is_none() {
            self.inner.lock().unwrap().phase = VmPhase::CleanupUnverified;
        }
        verified
    }
    pub(super) async fn wait(&self, end: Instant) -> bool {
        let mut rx = self.done.subscribe();
        tokio::time::timeout_at(end.into(), rx.wait_for(|v| v.is_some()))
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|v| *v == Some(true))
    }
    pub(super) fn quarantined(&self) -> bool {
        self.inner.lock().unwrap().phase == VmPhase::CleanupUnverified
    }
    pub(super) fn run_id(&self) -> &str {
        &self.id
    }
}
#[cfg(all(test, target_os = "macos"))]
#[derive(Default)]
pub(super) struct Hooks {
    pub test_ca: Mutex<Option<Vec<u8>>>,
    pub test_loopback: std::sync::atomic::AtomicBool,
    pub clock_advance_ms: std::sync::atomic::AtomicI64,
    pub pause_stream: std::sync::atomic::AtomicBool,
    pub stream_entered: tokio::sync::Notify,
    pub pause_before_exec: std::sync::atomic::AtomicBool,
    pub missing_vz: std::sync::atomic::AtomicBool,
    pub missing_group: std::sync::atomic::AtomicBool,
    pub force_kill: std::sync::atomic::AtomicBool,
    pub prepared: tokio::sync::Notify,
    pub executed: tokio::sync::Notify,
    pub exec_count: std::sync::atomic::AtomicUsize,
    pub canaries: Mutex<Option<Vec<Vec<u8>>>>,
    pub scanned_helpers: std::sync::atomic::AtomicUsize,
}
#[derive(Default)]
pub(crate) struct Lifecycle {
    pub(crate) startup: std::sync::OnceLock<watch::Receiver<bool>>,
    pub(crate) panic_notice: watch::Sender<()>,
    pub(crate) known_credentials: Mutex<crate::redact::SecretRedactor>,
    #[cfg(all(test, target_os = "macos"))]
    pub(super) hooks: Hooks,
    entries: Mutex<HashMap<String, Arc<SandboxInstance>>>,
    #[cfg(test)]
    pub(crate) resource_sample: Mutex<Option<resources::HostSample>>,
    resource_gc_running: std::sync::atomic::AtomicBool,
}
impl Lifecycle {
    fn retention_now(&self) -> i64 {
        #[cfg(all(test, target_os = "macos"))]
        {
            now_ms().saturating_add(self.hooks.clock_advance_ms.load(Ordering::SeqCst))
        }
        #[cfg(not(all(test, target_os = "macos")))]
        {
            now_ms()
        }
    }
    pub(crate) fn full(&self) -> bool {
        let entries = self.entries.lock().unwrap();
        // A business start joins the startup round before acquiring its own slot.
        // reserve() still applies the hard quota to every actual VM.
        entries.len() >= MAX_L3_VMS
            && !(self.startup.get().is_some_and(|s| !*s.borrow())
                && entries
                    .values()
                    .any(|vm| vm.inner.lock().unwrap().phase == VmPhase::Probing))
    }
    #[cfg(test)]
    pub(crate) fn reserve(&self, id: String) -> Result<Arc<SandboxInstance>> {
        self.reserve_resources(
            id,
            resources::Reservation::new(atomium_vm_proto::VmRole::Standard, 0),
            resources::HostSample::healthy(),
        )
        .map_err(Into::into)
    }
    fn check_resources(
        &self,
        host: resources::HostSample,
        reservation: resources::Reservation,
        count: usize,
    ) -> Result<(), resources::Refusal> {
        let entries = self.entries.lock().unwrap();
        let waiting_for_startup = reservation.role.is_business()
            && self.startup.get().is_some_and(|round| !*round.borrow());
        let mut ledger = resources::ResourceLedger::observe(&entries, waiting_for_startup);
        for _ in 0..count {
            ledger.admit(host, reservation, false)?;
            ledger.add(reservation);
        }
        Ok(())
    }
    fn reserve_resources(
        &self,
        id: String,
        reservation: resources::Reservation,
        host: resources::HostSample,
    ) -> Result<Arc<SandboxInstance>, resources::Refusal> {
        let mut entries = self.entries.lock().unwrap();
        resources::ResourceLedger::observe(&entries, false).admit(host, reservation, false)?;
        assert!(!entries.contains_key(&id), "duplicate VM identity");
        let vm = Arc::new(SandboxInstance::new(
            id.clone(),
            rand::random::<u64>() % i64::MAX as u64 + 1,
            VmPhase::Preparing,
            reservation,
        ));
        entries.insert(id, vm.clone());
        Ok(vm)
    }
    pub(crate) fn claim_retained(
        &self,
        old: &Arc<SandboxInstance>,
        phase: VmPhase,
        host: Option<resources::HostSample>,
    ) -> Result<Arc<SandboxInstance>> {
        let mut entries = self.entries.lock().unwrap();
        ensure!(
            entries.get(&old.id).is_some_and(|v| Arc::ptr_eq(v, old))
                && old.inner.lock().unwrap().phase == VmPhase::Retained,
            "disk busy"
        );
        let generation = old
            .generation
            .checked_add(1)
            .context("generation exhausted")?;
        let reservation = if phase == VmPhase::Extracting {
            let reservation = resources::Reservation {
                role: atomium_vm_proto::VmRole::Extract,
                ..old.reservation
            };
            resources::ResourceLedger::observe(&entries, false).admit(
                host.context("missing extraction resource observation")?,
                reservation,
                true,
            )?;
            reservation
        } else {
            old.reservation
        };
        let vm = Arc::new(SandboxInstance::new(
            old.id.clone(),
            generation,
            phase,
            reservation,
        ));
        entries.insert(old.id.clone(), vm.clone());
        Ok(vm)
    }
    pub(crate) fn phase(&self, vm: &SandboxInstance, phase: VmPhase) -> Result<()> {
        let mut inner = vm.inner.lock().unwrap();
        ensure!(
            inner.stop.is_none()
                && !matches!(
                    inner.phase,
                    VmPhase::Retained | VmPhase::Finalizing | VmPhase::CleanupUnverified
                ),
            "generation revoked"
        );
        inner.phase = phase;
        Ok(())
    }
    pub(crate) fn idle_for_wal(&self) -> bool {
        use std::sync::TryLockError;
        let entries = match self.entries.try_lock() {
            Ok(entries) => entries,
            Err(TryLockError::WouldBlock) => return false,
            Err(TryLockError::Poisoned(error)) => panic!("L3 registry poisoned: {error}"),
        };
        entries.values().all(|vm| {
            let inner = match vm.inner.try_lock() {
                Ok(inner) => inner,
                Err(TryLockError::WouldBlock) => return false,
                Err(TryLockError::Poisoned(error)) => panic!("L3 instance poisoned: {error}"),
            };
            matches!(inner.phase, VmPhase::Retained | VmPhase::CleanupUnverified)
        })
    }

    pub(crate) fn snapshot(&self) -> Vec<Arc<SandboxInstance>> {
        self.entries
            .lock()
            .unwrap()
            .values()
            .filter(|vm| {
                !matches!(
                    vm.inner.lock().unwrap().phase,
                    VmPhase::Retained | VmPhase::Finalizing
                )
            })
            .cloned()
            .collect()
    }
    fn release(&self, vm: &Arc<SandboxInstance>) {
        let mut entries = self.entries.lock().unwrap();
        if entries.get(&vm.id).is_some_and(|e| Arc::ptr_eq(e, vm)) {
            entries.remove(&vm.id);
        }
    }
    pub(crate) fn get(&self, id: &str) -> Option<Arc<SandboxInstance>> {
        self.entries.lock().unwrap().get(id).cloned()
    }
}

fn clean(dir: &Path, journal: &mut Journal, keep: bool) -> Result<()> {
    if journal.disk.is_some() {
        ensure!(journal.disk_matches(dir), "workspace identity changed");
    }
    if keep && journal.disk.is_some() {
        journal.retain = true;
        journal.phase = VmPhase::Retained;
        journal.retained_at_ms.get_or_insert_with(|| {
            journal
                .created_at_ms
                .unwrap_or_else(|| now_ms().saturating_sub(retained::TTL_MS))
        });
        journal.write(dir)?;
        for entry in fs::read_dir(dir)? {
            let e = entry?;
            if e.file_name() == "workspace.ext4" || e.file_name() == "lease.json" {
                continue;
            }
            if e.file_type()?.is_dir() {
                fs::remove_dir_all(e.path())?
            } else {
                fs::remove_file(e.path())?
            }
        }
    } else {
        let root = dir.parent().context("missing lease parent")?;
        let id = dir
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid lease name")?;
        let trash = root.join(format!("discarding-{id}"));
        fs::rename(dir, &trash)?;
        File::open(root)?.sync_all()?;
        fs::remove_dir_all(trash)?;
        File::open(root)?.sync_all()?;
    }
    Ok(())
}

fn guarded_dir_name(id: &str) -> bool {
    id.strip_prefix("l3-")
        .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok())
}

pub(crate) fn recover(
    root: &Path,
    runs: &atomium_core::RunStore,
    broker: &atomium_core::WorkspaceBroker,
    latched: bool,
) -> Result<Lifecycle> {
    recover_at(root, runs, broker, latched, now_ms())
}

pub(crate) fn recover_at(
    root: &Path,
    runs: &atomium_core::RunStore,
    broker: &atomium_core::WorkspaceBroker,
    latched: bool,
    at: i64,
) -> Result<Lifecycle> {
    let registry = Lifecycle::default();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if id.strip_prefix("discarding-").is_some_and(guarded_dir_name) {
            ensure!(entry.file_type()?.is_dir(), "invalid pending retirement");
            fs::remove_dir_all(entry.path())?;
            continue;
        }
        if !guarded_dir_name(&id) {
            continue;
        }
        ensure!(entry.file_type()?.is_dir(), "invalid VM directory");
        let dir = entry.path();
        let path = dir.join("lease.json");
        if !path.try_exists()? {
            // No VM can boot before the durable lease and helper identity are committed.
            ensure!(
                fs::read_dir(&dir)?.all(|e| e.is_ok_and(|v| v.file_name() == "lease.tmp")),
                "missing VM journal"
            );
            fs::remove_dir_all(dir)?;
            continue;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.len() <= 16384
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o077 == 0,
            "invalid VM lease metadata"
        );
        let mut j: Journal = serde_json::from_reader(file)?;
        // A crash can precede persistence of the stop timestamp. Creation always
        // precedes that stop, while a rewritten journal's mtime can follow it.
        let created_ms = |m: &fs::Metadata| {
            m.created()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_millis()
                .try_into()
                .ok()
        };
        let bound = [
            j.created_at_ms,
            runs.get(&id)?.map(|record| record.created_at_ms),
            created_ms(&fs::metadata(&dir)?),
            fs::symlink_metadata(dir.join("workspace.ext4"))
                .ok()
                .and_then(|m| created_ms(&m)),
        ]
        .into_iter()
        .flatten()
        .filter(|created| *created <= at)
        .min()
        .unwrap_or_else(|| at.saturating_sub(retained::TTL_MS));
        j.restore_retention_start(bound);
        let mut source = &mut j;
        while let Some(ref mut original) = source.original {
            source = original;
        }
        // Final credential exclusions precede the durable termination proof.
        // An interrupted supervisor cannot attest that its exclusion set is complete.
        if source
            .proof
            .is_none_or(|proof| proof.generation != source.generation)
            || !source
                .credential_guard_committed
                .unwrap_or(source.phase == VmPhase::Retained)
        {
            source.manifest = None;
        } else {
            source.credential_guard_committed = Some(true);
        }
        if j.boot_permitted && j.xpc.is_none() && j.disk_matches(&dir) {
            j.xpc = host::observe_xpc(&dir.join("workspace.ext4"));
        }
        let helper_image = dir.join("atomium-vm-host");
        if let Some(helper) = j.helper.filter(|h| {
            h.alive()
                && host::owns_executable(h.pid, &helper_image)
                && unsafe { libc::getpgid(h.pid) } == h.pid
        }) {
            // The leader's start identity is checked immediately before the only group signal.
            unsafe {
                libc::kill(-helper.pid, libc::SIGKILL);
            }
            let end = Instant::now() + Duration::from_secs(2);
            while !helper.gone() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let a = match j.helper {
            Some(h) => h.gone() && !atomium_runtime::process_group_alive(h.pid.into()),
            None => !j.boot_permitted && (j.disk.is_none() || host::unheld(&helper_image)),
        };
        let independent_observation = || {
            j.disk_matches(&dir)
                && host::observed_gone(j.xpc, &dir.join("workspace.ext4"), j.original.is_some())
        };
        let mut b = !j.boot_permitted || independent_observation();
        if a && !b && j.xpc.is_some() && j.proof.is_none_or(|proof| !proof.verified(j.generation)) {
            let end = Instant::now() + Duration::from_millis(500);
            while !b && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
                b = independent_observation();
            }
        }
        let persisted = j.proof.is_some_and(|p| p.verified(j.generation));
        let free =
            j.disk.is_none() || (j.disk_matches(&dir) && host::unheld(&dir.join("workspace.ext4")));
        let verified = free && a && (b || persisted && j.xpc.is_none_or(Identity::gone));
        let keep = !j.probe_media && (j.retain || latched || j.boot_permitted);
        if verified {
            j.proof = Some(Termination::new(j.generation, true, true));
            if let Some(original) = j.original.take() {
                j = *original;
            }
            let expired = j
                .retained_at_ms
                .is_some_and(|start| at >= start.saturating_add(retained::TTL_MS));
            let rescued = if let Some(ws) = &j.workspace_id {
                broker.list_candidates(Some(ws))?.iter().any(|c| {
                    c.crash_consistent_only
                        && c.retained_disk_id.as_deref() == Some(&id)
                        && c.baseline_digest == j.baseline_digest.as_deref().unwrap_or("")
                        && Path::new(&c.frozen_dir).is_dir()
                })
            } else {
                false
            };
            clean(&dir, &mut j, keep && !expired && !rescued)?;
        } else {
            j.phase = VmPhase::CleanupUnverified;
            j.retain = true;
            j.write(&dir)?;
        }
        if let Some(mut rec) = runs.get(&id)? {
            if let Some(session) = &rec.session_id {
                runs.revoke_portal_sessions(&[(id.clone(), session.clone(), vec![])])?;
            }
            rec.status = if verified {
                TaskStatus::Stopped
            } else {
                TaskStatus::CleanupUnverified
            };
            rec.cleanup_verified = verified;
            rec.updated_at_ms = now_ms();
            runs.upsert(&rec)?;
        }
        if dir.exists() {
            let vm = Arc::new(SandboxInstance::new(
                id.clone(),
                j.last_generation.unwrap_or(j.generation),
                j.phase,
                j.reservation.unwrap_or_else(resources::Reservation::legacy),
            ));
            vm.inner.lock().unwrap().probe_media = j.probe_media;
            vm.done.send_replace(Some(verified));
            registry.entries.lock().unwrap().insert(id, vm);
        }
    }
    // Missing media or journal cannot establish either host termination observation.
    for mut record in runs.list()? {
        if !guarded_dir_name(&record.run_id)
            || record.cleanup_verified
            || registry.get(&record.run_id).is_some()
        {
            continue;
        }
        if matches!(
            record.status,
            TaskStatus::Prepared
                | TaskStatus::Running
                | TaskStatus::Stopping
                | TaskStatus::Revoking
                | TaskStatus::CleanupUnverified
        ) {
            let id = record.run_id.clone();
            record.status = TaskStatus::CleanupUnverified;
            runs.upsert(&record)?;
            let vm = Arc::new(SandboxInstance::new(
                id.clone(),
                0,
                VmPhase::CleanupUnverified,
                resources::Reservation::legacy(),
            ));
            vm.done.send_replace(Some(false));
            registry.entries.lock().unwrap().insert(id, vm);
        }
    }
    Ok(registry)
}

fn unavailable() -> RpcErr {
    (-32003, "L3 isolation unavailable".into(), None)
}

// Until the blocking supervisor takes ownership, cancellation of the start future
// must also return its in-memory reservation. No media exists at this point.
struct PreparationSlot<'a> {
    state: &'a DaemonState,
    vm: &'a Arc<SandboxInstance>,
    handed_off: bool,
}
impl Drop for PreparationSlot<'_> {
    fn drop(&mut self) {
        if !self.handed_off {
            self.state.l3.release(self.vm);
            self.vm.done.send_replace(Some(true));
        }
    }
}

pub(crate) async fn launch(
    state: &Arc<DaemonState>,
    cfg: L3VmConfig,
    mut req: RunStartRequest,
) -> Result<RunRecord, RpcErr> {
    atomium_vm_proto::validate_exec_parts(&req.program, &req.args, &req.env).map_err(|_| {
        (
            -32602,
            "run command exceeds L3 64KiB control frame limit".into(),
            None,
        )
    })?;
    let early_profile = state
        .profiles
        .get(&req.profile_id)
        .map_err(|_| unavailable())?;
    if let Some(profile) = early_profile
        .as_ref()
        .filter(|profile| profile.state == atomium_protocol::ProfileState::Active)
    {
        let reservation = resources::Reservation::new(
            resources::business_role(profile),
            cfg.artifact_disk_budget().map_err(|_| unavailable())?,
        );
        let host = resources::sample_async(state).await?;
        if host.yellow() {
            resources::start_yellow_gc(state);
        }
        let _gate = state.spawn_gate.lock().await;
        state
            .l3
            .check_resources(host, reservation, 1)
            .map_err(resources::Refusal::rpc)?;
    }
    // Wait outside the registry so startup measurements can reserve their own slots.
    let mut panic = state.l3.panic_notice.subscribe();
    let manifest = tokio::select! {
        biased;
        _ = panic.changed() => return Err(crate::isolation::panic_error()),
        result = crate::isolation::admitted_manifest(state) => result?,
    };
    // Startup probes may outlive a profile recapture or edit. Reserve against the current identity.
    let profile = state
        .profiles
        .get(&req.profile_id)
        .map_err(|_| unavailable())?
        .ok_or_else(|| (-32004, "profile not found".into(), None))?;
    if profile.state != atomium_protocol::ProfileState::Active {
        return Err((-32002, "inactive profile".into(), None));
    }
    let host = resources::sample_async(state).await?;
    let reservation = resources::Reservation::new(
        resources::business_role(&profile),
        cfg.artifact_disk_budget().map_err(|_| unavailable())?,
    );
    let vm = {
        let _gate = state.spawn_gate.lock().await;
        if state.panic_latched.load(Ordering::SeqCst)
            || panic.has_changed().expect("daemon owns panic notice")
        {
            return Err(crate::isolation::panic_error());
        }
        state
            .l3
            .reserve_resources(format!("l3-{}", uuid::Uuid::now_v7()), reservation, host)
            .map_err(resources::Refusal::rpc)?
    };
    let mut preparing = PreparationSlot {
        state,
        vm: &vm,
        handed_off: false,
    };
    let session = format!("ses-{}", uuid::Uuid::now_v7());
    let credentials = Credentials::prepare(state, &vm, session.clone(), &profile, &mut req)?;
    atomium_vm_proto::validate_exec_parts(&req.program, &req.args, &req.env).map_err(|_| {
        (
            -32602,
            "run command with profile environment exceeds L3 64KiB control frame limit".into(),
            None,
        )
    })?;
    let workspace = match &req.workspace_id {
        Some(id) => Some(workspace::Writer::reserve(state, &vm, id).await?),
        None => None,
    };
    let at = now_ms();
    let record = RunRecord {
        session_id: Some(session),
        run_id: vm.id.clone(),
        profile_id: profile.id.clone(),
        agent_kind: profile.agent_kind.clone(),
        program: format!(
            "sha256:{}",
            atomium_core::EncryptedVault::digest_hex(req.program.as_bytes())
        ),
        args: vec![],
        status: TaskStatus::Prepared,
        exit_code: None,
        proxy_port: None,
        cleanup_verified: false,
        token_refreshed: false,
        snapshot_version: match &profile.credential {
            atomium_protocol::CredentialSpec::OauthSnapshot {
                snapshot_version, ..
            } => Some(*snapshot_version),
            _ => None,
        },
        reason: None,
        created_at_ms: at,
        updated_at_ms: at,
    };
    let (tx, rx) = oneshot::channel();
    preparing.handed_off = true;
    drop(preparing);
    let worker_state = state.clone();
    tokio::task::spawn_blocking(move || {
        supervise(
            worker_state,
            vm,
            cfg,
            manifest,
            Work::Business(Box::new(Run {
                profile,
                credentials,
                workspace,
                request: req,
                record,
                started: Some(tx),
            })),
        )
    });
    match rx.await {
        Ok(Ok(record)) => Ok(record),
        _ if state.panic_latched.load(Ordering::SeqCst) => Err(crate::isolation::panic_error()),
        Ok(Err(error)) => Err(error),
        _ => Err(unavailable()),
    }
}

struct Run {
    profile: atomium_protocol::IdentityProfile,
    credentials: Credentials,
    workspace: Option<workspace::Writer>,
    request: RunStartRequest,
    record: RunRecord,
    started: Option<oneshot::Sender<Result<RunRecord, RpcErr>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    Boot,
    Files,
    Identity,
    Network,
    Gateway,
    Credentials,
    Descriptors,
    Portal,
    Workspace,
}

pub(crate) async fn measure(
    state: &Arc<DaemonState>,
    cfg: L3VmConfig,
    manifest: String,
    kind: ProbeKind,
) -> Result<(), &'static str> {
    let host = resources::sample_async(state)
        .await
        .map_err(|_| "probe host resources unavailable")?;
    let reservation = resources::Reservation::new(
        atomium_vm_proto::VmRole::Probe,
        cfg.artifact_disk_budget()
            .map_err(|_| "probe artifacts unavailable")?,
    );
    let vm = {
        let _gate = state.spawn_gate.lock().await;
        if state.panic_latched.load(Ordering::SeqCst) {
            return Err("probe reservation refused");
        }
        let Ok(vm) =
            state
                .l3
                .reserve_resources(format!("l3-{}", uuid::Uuid::now_v7()), reservation, host)
        else {
            return Err("probe reservation refused");
        };
        state.l3.phase(&vm, VmPhase::Probing).expect("new probe");
        vm
    };
    let daemon = state.clone();
    let probe = vm.clone();
    let mut job = tokio::task::spawn_blocking(move || {
        supervise(daemon, probe, cfg, manifest, Work::Probe(kind))
    });
    match tokio::time::timeout(Duration::from_secs(30), &mut job).await {
        Ok(result) => result.unwrap_or(Err("probe worker failed")),
        Err(_) => {
            {
                let _gate = state.spawn_gate.lock().await;
                vm.stop(false, Instant::now() + Duration::from_secs(4));
            }
            vm.close_streams();
            let _ = job.await;
            Err("probe deadline elapsed")
        }
    }
}

pub(crate) struct GuestOutputForwarder<'a> {
    state: &'a DaemonState,
    run_id: &'a str,
    redactor: Arc<Mutex<crate::redact::RunLogRedactor>>,
    stdout_bytes: usize,
    stdout_truncated: bool,
    stderr_bytes: usize,
    stderr_truncated: bool,
    pub(crate) discarded_during_panic: bool,
}

impl<'a> GuestOutputForwarder<'a> {
    pub(crate) fn new(
        state: &'a DaemonState,
        run_id: &'a str,
        redactor: Arc<Mutex<crate::redact::RunLogRedactor>>,
    ) -> Self {
        Self {
            state,
            run_id,
            redactor,
            stdout_bytes: 0,
            stdout_truncated: false,
            stderr_bytes: 0,
            stderr_truncated: false,
            discarded_during_panic: false,
        }
    }

    /// Treats guest-reported flags/lengths as untrusted, enforces 8 KiB/1 MiB caps, and redacts secrets.
    pub(crate) fn handle(&mut self, stderr: bool, truncated: bool, line: String) {
        let (stream, emitted_bytes, truncation_notified) = if stderr {
            ("stderr", &mut self.stderr_bytes, &mut self.stderr_truncated)
        } else {
            ("stdout", &mut self.stdout_bytes, &mut self.stdout_truncated)
        };
        if *truncation_notified {
            return;
        }
        let guard = self.redactor.lock().expect("run redactor lock poisoned");
        let digest_only = guard.digest_only;
        let redactor = guard.redactor.clone();
        drop(guard);
        let text = if truncated || line.len() > crate::redact::MAX_LOG_LINE_BYTES {
            crate::redact::ChildLogLine::Truncated
        } else {
            crate::redact::ChildLogLine::Text(line)
        }
        .into_audit_text(digest_only);
        self.discarded_during_panic |= crate::redact::emit_bounded_log_line(
            self.state,
            self.run_id,
            stream,
            &text,
            &redactor,
            emitted_bytes,
            truncation_notified,
        );
    }
}

enum Work {
    Business(Box<Run>),
    Probe(ProbeKind),
    Pair(probe_lifecycle::PairMember),
    RescueSource(atomium_protocol::WorkspaceSnapshot),
    Lifecycle {
        ready: oneshot::Sender<()>,
        cancel_before_agent: bool,
    },
}

fn supervise(
    state: Arc<DaemonState>,
    vm: Arc<SandboxInstance>,
    cfg: L3VmConfig,
    manifest: String,
    work: Work,
) -> Result<(), &'static str> {
    let (mut run, probe, lifecycle, pair, rescue) = match work {
        Work::Business(run) => (Some(*run), None, None, None, None),
        Work::Probe(kind) => (None, Some(kind), None, None, None),
        Work::Pair(member) => (None, None, None, Some(member), None),
        Work::RescueSource(snapshot) => (None, None, None, None, Some(snapshot)),
        Work::Lifecycle {
            ready,
            cancel_before_agent,
        } => (None, None, Some((ready, cancel_before_agent)), None, None),
    };
    let dir = state.runs_dir.join(&vm.id);
    let rescue_source = rescue.is_some();
    let workspace = rescue.or_else(|| {
        run.as_ref()
            .and_then(|r| r.workspace.as_ref())
            .map(|w| w.snapshot.clone())
    });
    let mut journal = Journal {
        reservation: Some(vm.reservation),
        probe_media: run.is_none(),
        created_at_ms: Some(now_ms()),
        credential_guard_committed: Some(false),
        workspace_id: workspace.as_ref().map(|ws| ws.workspace_id.clone()),
        baseline_digest: workspace.as_ref().map(|ws| ws.baseline_digest.clone()),
        manifest: Some(manifest.clone()),
        disk_generation: Some(vm.generation),
        original: None,
        last_generation: None,
        generation: vm.generation,
        helper: None,
        xpc: None,
        disk: None,
        boot_permitted: false,
        phase: vm.inner.lock().unwrap().phase,
        retain: false,
        proof: None,
        retained_at_ms: None,
    };

    let mut candidate = None;
    let mut backend = None;
    let mut owned = false;
    let mut published = false;
    let mut discarded_during_panic = false;
    let mut stage = "media preparation";
    let work = (|| -> Result<i32> {
        vm.admit(|| ())?;
        resources::recheck(&state, &vm)?;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        owned = true;
        journal.write(&dir)?;
        resources::recheck(&state, &vm)?;
        let media = cfg.prepare(&dir, vm.generation, &manifest, vm.reservation.role, || {
            if vm.revoked() {
                return Err(std::io::Error::other("VM generation revoked"));
            }
            Ok(())
        })?;
        if rescue_source {
            // P12 hashes only this newly created private synthetic disk.
            let disk = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(dir.join("workspace.ext4"))?;
            disk.set_len(64 << 20)?;
            disk.sync_all()?;
        }
        let disk = fs::symlink_metadata(dir.join("workspace.ext4"))?;
        journal.disk = Some((disk.dev(), disk.ino(), disk.len()));
        journal.write(&dir)?;
        if let Some(writer) = run.as_ref().and_then(|run| run.workspace.as_ref()) {
            state.broker.bind_vm_workspace(
                &writer.snapshot,
                &vm.id,
                &workspace::fingerprints(&state, &vm.id),
            )?;
            vm.inner.lock().unwrap().workspace_id = Some(writer.snapshot.workspace_id.clone());
        }
        let (helper, mut spec) = media.transfer_to_lease();
        if probe == Some(ProbeKind::Files) {
            probes::prepare_tools(&mut spec, &dir)?;
        }
        let services = if let Some(member) = &pair {
            Some(member.install(&dir, &vm)?)
        } else if matches!(
            probe,
            Some(
                ProbeKind::Network
                    | ProbeKind::Portal
                    | ProbeKind::Credentials
                    | ProbeKind::Gateway
            )
        ) {
            Some(probe_services::Control::new(
                &dir,
                &cfg,
                &vm,
                probe == Some(ProbeKind::Credentials),
            )?)
        } else {
            None
        };
        {
            let _gate = state.spawn_gate.blocking_lock();
            let mut inner = vm.inner.lock().unwrap();
            ensure!(
                inner.stop.is_none() && !state.panic_latched.load(Ordering::SeqCst),
                "VM revoked"
            );
            let owner = services.as_ref().map_or(&state, |c| &c.state);
            let host = L3LinuxVmBackend::spawn(&helper, vm.clone(), owner.clone())?;
            inner.helper = host.identity.map(|id| (id, host.child.clone()));
            backend = Some(host);
        }
        let host = backend.as_mut().unwrap();
        journal.helper = Some(host.identity.context("missing helper identity")?);
        journal.boot_permitted = true;
        journal.write(&dir)?;
        stage = "workspace control preparation";
        let control = if matches!(
            probe,
            Some(ProbeKind::Files | ProbeKind::Identity | ProbeKind::Workspace)
        ) {
            Some(probes::WorkspaceControl::prepare(&dir, &vm.id)?)
        } else {
            None
        };
        let import = workspace
            .as_ref()
            .or_else(|| control.as_ref().map(|c| &c.snapshot));
        let empty = dir.join("baseline");
        let baseline = if let Some(ws) = import {
            Path::new(&ws.baseline_dir)
        } else {
            fs::create_dir(&empty)?;
            &empty
        };
        let files = import.map_or(&[][..], |ws| ws.files.as_slice());
        if let Some(ws) = import {
            ensure!(
                atomium_core::compute_tree_digest(files) == ws.baseline_digest,
                "baseline identity mismatch"
            );
        }
        stage = "boot and baseline import";
        host.boot(&vm, spec, baseline, files, |host| {
            host.xpc = host::observe_xpc(&dir.join("workspace.ext4"));
            journal.xpc = host.xpc;
            journal.write(&dir)?;
            #[cfg(all(test, target_os = "macos"))]
            {
                state.l3.hooks.prepared.notify_one();
                while state.l3.hooks.pause_before_exec.load(Ordering::SeqCst) {
                    vm.admit(|| ())?;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            vm.admit(|| ())
        })?;
        vm.admit(|| ())?;
        if rescue_source {
            stage = "live synthetic workspace write before stop";
            ensure!(
                state
                    .l3
                    .claim_retained(&vm, VmPhase::Extracting, Some(resources::sample(&state)?))
                    .is_err(),
                "running disk claim accepted"
            );
            let receipt = host.guest(
                &vm,
                atomium_vm_proto::HostToGuest::RunExec {
                    argv: vec![
                        "/bin/busybox".into(),
                        "sh".into(),
                        "-ec".into(),
                        "echo recovered > marker && /bin/busybox sync".into(),
                    ],
                    env: Default::default(),
                },
                Instant::now() + Duration::from_secs(5),
            )?;
            ensure!(
                receipt == atomium_vm_proto::GuestToHost::Exit { status: 0 },
                "synthetic write failed"
            );
            vm.stop(true, Instant::now() + Duration::from_secs(4));
            return Ok(0);
        }
        if let Some(member) = pair {
            stage = "paired session boundaries";
            member.check(&vm, host, services.as_ref().expect("pair services"))?;
            return Ok(0);
        }
        if probe == Some(ProbeKind::Descriptors) {
            stage = "descriptor ownership or close-on-exec controls";
            host.descriptor_canary(&vm, &helper, &mut stage)?;
            stage = "private frame rejection and descriptor cleanup";
            probe_fds::verify_rejection()?;
        }
        if let Some((ready, cancel_before_agent)) = lifecycle {
            if !cancel_before_agent {
                stage = "PID 1 subtree reclamation";
                let msg = atomium_vm_proto::HostToGuest::Canary {
                    kind: atomium_vm_proto::CanaryKind::ProcessTree,
                    nonce: hex::encode(rand::random::<[u8; 16]>()),
                };
                ensure!(
                    host.guest(&vm, msg, Instant::now() + Duration::from_secs(5))?
                        == atomium_vm_proto::GuestToHost::Ok,
                    "process tree unverified"
                );
            }
            ready
                .send(())
                .map_err(|_| anyhow::anyhow!("probe cancelled"))?;
            tokio::runtime::Handle::current().block_on(async {
                tokio::time::timeout(Duration::from_secs(100), vm.stopping.notified()).await
            })?;
            return Ok(0);
        }
        if let (Some(services), Some(kind)) = (&services, probe) {
            stage = "session service control";
            services.check(&vm, host, kind)?;
        }
        if let Some(control) = control {
            if probe == Some(ProbeKind::Identity) {
                stage = "synthetic host services and guest identity";
                control.identities(&vm, host, Instant::now() + Duration::from_secs(5))?;
            } else if probe == Some(ProbeKind::Files) {
                stage = "read-only tools or host file controls";
                control.files(&vm, host, Instant::now() + Duration::from_secs(5))?;
            } else {
                control.freeze(
                    &dir,
                    &vm,
                    host,
                    Instant::now() + Duration::from_secs(5),
                    &mut stage,
                )?;
            }
        }
        let Some(run) = &mut run else { return Ok(0) };
        let record = &mut run.record;
        let req = &mut run.request;
        ensure!(
            crate::isolation::l3_evidence_current(&state, &manifest),
            "VM admission expired"
        );
        let mut argv = vec![std::mem::take(&mut req.program)];
        argv.append(&mut req.args);
        let end = Instant::now()
            .checked_add(Duration::from_millis(
                req.timeout_ms.unwrap_or(86400000) as u64
            ))
            .context("invalid deadline")?;
        if let Some((path, bytes)) = run.credentials.projection.take() {
            host.project(&vm, path, &bytes, end)?;
        }
        state.runs.upsert(record)?;
        published = true;
        let portal = crate::portal::PortalCredentials {
            redactor: run.credentials.redactor.clone(),
            home: dir.clone(),
            projection: None,
        };
        let handle = tokio::runtime::Handle::current();
        ensure!(
            handle.block_on(crate::portal::publish(
                &state,
                &vm.id,
                &run.credentials.services.session,
                req.timeout_ms.map(|ms| now_ms().saturating_add(ms)),
                crate::portal::Endpoint::Vm(vm.clone()),
                portal,
                &run.profile
            )),
            "portal registration failed"
        );
        vm.admit(|| *vm.services.lock().unwrap() = Some(run.credentials.services.clone()))?;
        let mut forwarder =
            GuestOutputForwarder::new(&state, &vm.id, run.credentials.redactor.clone());
        let command = atomium_vm_proto::HostToGuest::RunExec {
            argv,
            env: std::mem::take(&mut req.env),
        };
        let status = host.execute(
            &vm,
            command,
            end,
            &manifest,
            || {
                state.l3.phase(&vm, VmPhase::Running)?;
                journal.phase = VmPhase::Running;
                journal.write(&dir)?;
                record.status = TaskStatus::Running;
                record.updated_at_ms = now_ms();
                let event = state
                    .runs
                    .mark_running(record, None, || {
                        vm.revoked() || state.panic_latched.load(Ordering::SeqCst)
                    })?
                    .context("generation interrupted")?;
                let _gate = state.spawn_gate.blocking_lock();
                ensure!(!state.panic_latched.load(Ordering::SeqCst), "VM revoked");
                vm.admit(|| state.broadcast_event(event))?;
                ensure!(
                    vm.admit(|| run.started.take().unwrap().send(Ok(record.clone())).is_ok())?,
                    "start caller disconnected"
                );
                #[cfg(all(test, target_os = "macos"))]
                {
                    state.l3.hooks.executed.notify_one();
                }
                Ok(())
            },
            |stderr, truncated, line| forwarder.handle(stderr, truncated, line),
        );
        discarded_during_panic = forwarder.discarded_during_panic;
        let status = status?;
        if let Some(ws) = &workspace {
            candidate = Some(workspace::receive(
                &state,
                &vm,
                ws,
                host,
                Instant::now() + atomium_vm_proto::workspace::STREAM_TIMEOUT,
            )?);
        }
        Ok(status)
    })();
    vm.disable_services();
    if published {
        tokio::runtime::Handle::current().block_on(crate::portal::close(
            &state,
            Some(&vm.id),
            atomium_protocol::PortalDecidedBy::Policy,
        ));
    }
    let (keep, deadline) = vm
        .inner
        .lock()
        .unwrap()
        .stop
        .unwrap_or((false, Instant::now() + Duration::from_secs(4)));
    #[cfg(all(test, target_os = "macos"))]
    if state.l3.hooks.force_kill.load(Ordering::SeqCst) {
        if let Some(id) = backend
            .as_ref()
            .and_then(|h| h.identity)
            .filter(|i| i.alive() && unsafe { libc::getpgid(i.pid) } == i.pid)
        {
            unsafe {
                libc::kill(-id.pid, libc::SIGKILL);
            }
        }
    }
    let proof = backend.as_mut().map_or_else(
        || Termination::new(vm.generation, true, true),
        |h| h.stop(deadline, &dir.join("workspace.ext4"), false),
    );
    if let Some(host) = &backend {
        journal.xpc = host.xpc;
    }
    #[cfg(all(test, target_os = "macos"))]
    if let (Some(host), Some(canary)) = (
        &mut backend,
        state.l3.hooks.canaries.lock().unwrap().as_ref(),
    ) {
        host.check_output(canary);
        state
            .l3
            .hooks
            .scanned_helpers
            .fetch_add(1, Ordering::SeqCst);
    }
    #[cfg(all(test, target_os = "macos"))]
    let proof = Termination::new(
        proof.generation,
        proof.group_empty && !state.l3.hooks.missing_group.load(Ordering::SeqCst),
        proof.vz_stopped && !state.l3.hooks.missing_vz.load(Ordering::SeqCst),
    );
    let resource_refusal = work
        .as_ref()
        .err()
        .and_then(|error| error.downcast_ref::<resources::Refusal>())
        .map(|error| error.0)
        .or_else(|| {
            work.as_ref()
                .err()
                .and_then(|error| {
                    error.downcast_ref::<atomium_runtime::l3::InsufficientWorkspaceCapacity>()
                })
                .map(|_| "host_disk_capacity")
        });
    let mut work = work;
    if let Some(prepared) = candidate.filter(|_| proof.verified(vm.generation)) {
        if workspace::publish(&state, &vm, prepared, false).is_err() {
            work = Err(anyhow::anyhow!("workspace publication rejected"));
        }
    }
    let keep = {
        let _gate = state.spawn_gate.blocking_lock();
        let mut inner = vm.inner.lock().unwrap();
        let retain = inner.phase != VmPhase::Finalizing
            && (run.is_some() || rescue_source && work.is_ok())
            && (keep
                || inner.stop.is_some_and(|r| r.0)
                || state.panic_latched.load(Ordering::SeqCst));
        if proof.verified(vm.generation) && !retain {
            inner.phase = VmPhase::Finalizing;
        }
        retain
    };
    journal.retained_at_ms = vm.inner.lock().unwrap().stopped_at_ms;
    if keep {
        if let Some(ws) = &workspace {
            if state
                .broker
                .save_vm_credential_guard(
                    &ws.workspace_id,
                    &vm.id,
                    &workspace::fingerprints(&state, &vm.id),
                )
                .is_err()
            {
                // Failure to preserve the exclusion set leaves only verified disposal available.
                journal.manifest = None;
            } else {
                journal.credential_guard_committed = Some(true);
            }
        }
    }
    journal.proof = Some(proof);
    journal.retain = keep;
    let verified =
        proof.verified(vm.generation) && (!owned || clean(&dir, &mut journal, keep).is_ok());
    if !verified && owned {
        journal.phase = VmPhase::CleanupUnverified;
        journal.retain = true;
        if journal.write(&dir).is_err() {
            tracing::error!("VM quarantine journal write failed");
        }
    }
    let mut terminal_ok = true;
    let passed = matches!(work, Ok(0)) && verified && (!vm.revoked() || rescue_source && keep);
    if let Some(run) = run
        .as_mut()
        .filter(|_| published || !verified || vm.revoked())
    {
        let record = &mut run.record;
        record.status = if !verified {
            TaskStatus::CleanupUnverified
        } else if keep || vm.revoked() || (vm.freeze_requested() && work.is_ok()) {
            TaskStatus::Stopped
        } else if matches!(work, Ok(0)) {
            TaskStatus::Completed
        } else {
            TaskStatus::Blocked
        };
        record.cleanup_verified = verified;
        record.reason = if keep {
            Some("daemon_panic".into())
        } else if vm.revoked() {
            Some("cancelled".into())
        } else {
            None
        };
        record.exit_code = if vm.revoked() { None } else { work.ok() };
        record.updated_at_ms = now_ms();
        let finish = || -> Result<bool> {
            if !published {
                state.runs.upsert(record)?;
            }
            if keep {
                let committed = tokio::runtime::Handle::current().block_on(
                    crate::panic_control::finish_record(&state, record, discarded_during_panic),
                );
                return Ok(committed.cleanup_verified);
            }
            state.broadcast_event(state.runs.finish_run(record, verified)?);
            Ok(true)
        };
        terminal_ok = finish().unwrap_or_else(|_| {
            tracing::error!("VM terminal record not committed");
            false
        });
    }
    if !verified || !terminal_ok {
        vm.inner.lock().unwrap().phase = VmPhase::CleanupUnverified;
    } else if keep && journal.disk.is_some() {
        vm.inner.lock().unwrap().phase = VmPhase::Retained;
    } else {
        state.l3.release(&vm);
    }
    // The stop receipt includes release of profile and workspace ownership.
    let starter = run.and_then(|r| r.started);
    vm.done.send_replace(Some(verified && terminal_ok));
    if let Some(tx) = starter {
        let _ =
            tx.send(Err(resource_refusal.map_or_else(unavailable, |kind| {
                resources::Refusal(kind).rpc()
            })));
    }
    if passed {
        Ok(())
    } else if !verified {
        Err("termination or cleanup unverified")
    } else {
        Err(stage)
    }
}

pub(crate) async fn cancel(
    state: &Arc<DaemonState>,
    vm: Arc<SandboxInstance>,
) -> Result<RunRecord, (i32, String)> {
    let end = Instant::now() + Duration::from_secs(5);
    {
        let _gate = state.spawn_gate.lock().await;
        vm.stop(false, end);
    }
    vm.enforce_stop(end).await;
    state
        .runs
        .get(&vm.id)
        .map_err(|_| (-32000, "VM state unavailable".into()))?
        .ok_or_else(|| (-32004, "preparation cancelled".into()))
}

#[cfg(test)]
mod wal_tests {
    use super::*;

    #[test]
    fn wal_idleness_includes_finalizing_and_skips_contended_locks() {
        let lifecycle = Lifecycle::default();
        assert!(lifecycle.idle_for_wal());
        let vm = lifecycle.reserve("wal-fixture".into()).unwrap();
        for phase in [
            VmPhase::Preparing,
            VmPhase::Probing,
            VmPhase::Running,
            VmPhase::Extracting,
            VmPhase::Finalizing,
        ] {
            vm.inner.lock().unwrap().phase = phase;
            assert!(!lifecycle.idle_for_wal(), "{phase:?}");
        }
        for phase in [VmPhase::Retained, VmPhase::CleanupUnverified] {
            vm.inner.lock().unwrap().phase = phase;
            assert!(lifecycle.idle_for_wal(), "{phase:?}");
        }
        {
            let _guard = lifecycle.entries.lock().unwrap();
            assert!(!lifecycle.idle_for_wal());
        }
        {
            let _guard = vm.inner.lock().unwrap();
            assert!(!lifecycle.idle_for_wal());
        }
        assert!(lifecycle.idle_for_wal());
    }
}
