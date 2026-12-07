use anyhow::Result;
use atomium_core::{
    agy_oauth_writeback_identity_matches, decode_agy_oauth_for_file, is_process_alive,
    ApprovalStore, EncryptedVault, FileMasterKeyProvider, InMemoryKeychainAdapter, KeychainAdapter,
    LeaseManager, MasterKeyProvider, ProfileStore, RunStore, WorkspaceBroker,
};
use atomium_gateway::EgressProxyHandle;
use atomium_protocol::{
    ApprovalRequest, CredentialSpec, IdentityProfile, OAuthStorageMode, ProfileState,
    SubscriptionSummary, TaskEvent, TaskEventPayload,
};
use atomium_runtime::RuntimeBackend;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, watch, Mutex, Notify, Semaphore};

use crate::transport::{bind_socket, serve_listener};

const EVENT_BROADCAST_CAPACITY: usize = 1024;
pub(crate) const MAX_CONCURRENT_RUNS: usize = 32;

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub(crate) fn host_slot_key(service: &str, account: &str) -> String {
    format!("{service}:{account}")
}

pub(crate) struct ActiveRunControl {
    pub(crate) cancel_in_progress: bool,
    pub(crate) cancel_tx: watch::Sender<Option<String>>,
    pub(crate) egress_handle: Arc<Mutex<Option<EgressProxyHandle>>>,
    pub(crate) done_notify: Arc<Notify>,
    pub(crate) terminal: watch::Sender<Option<atomium_protocol::RunRecord>>,
    pub(crate) workspace_dir: PathBuf,
}

#[derive(Clone)]
pub(crate) struct PendingRunControl {
    pub(crate) cancel: watch::Sender<bool>,
    pub(crate) done: watch::Sender<bool>,
    pub(crate) terminal: watch::Sender<Option<atomium_protocol::RunRecord>>,
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct ProbeOutcomeInjector {
    pub(crate) failed_probe_ids: Vec<String>,
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct PolicyRenderInjector {
    pub(crate) malformed: bool,
    pub(crate) hold_fixture: bool,
    pub(crate) entered: Option<Arc<Notify>>,
}

pub struct DaemonState {
    pub(crate) portals: crate::portal::Portals,
    pub(crate) isolation: crate::isolation::IsolationState,
    #[cfg(test)]
    pub(crate) probe_outcome_injector: std::sync::Mutex<Option<ProbeOutcomeInjector>>,
    #[cfg(test)]
    pub(crate) policy_render_injector: std::sync::Mutex<Option<PolicyRenderInjector>>,
    pub(crate) panic_latched: std::sync::atomic::AtomicBool,
    pub(crate) panic_persisted: std::sync::atomic::AtomicBool,
    // C.5 cross-PR lock order: spawn_gate -> opener_gate -> spawn_fd_lock.
    // Long waits, hooks and child termination always happen outside these gates.
    pub(crate) spawn_gate: Mutex<()>,
    pub(crate) panic_gate: Mutex<()>,
    // Leaf lock serializing concurrent SQLite panic finalization; never acquire other locks inside it.
    pub(crate) panic_finalize_gate: Mutex<Option<std::time::Instant>>,
    pub(crate) preflight_runs: Mutex<HashMap<String, PendingRunControl>>,
    pub(crate) pending_runs: Mutex<HashMap<String, PendingRunControl>>,
    pub(crate) panic_cleanup:
        std::sync::Mutex<HashMap<String, (atomium_protocol::RunRecord, bool)>>,
    pub(crate) panic_cleanup_worker: std::sync::atomic::AtomicBool,
    pub(crate) leases: LeaseManager,
    pub(crate) profiles: ProfileStore,
    pub(crate) runs: RunStore,
    pub(crate) approvals: ApprovalStore,
    pub(crate) broker: WorkspaceBroker,
    pub(crate) vault: EncryptedVault,
    pub(crate) keychain: Arc<dyn KeychainAdapter>,
    pub(crate) runs_dir: PathBuf,
    event_tx: broadcast::Sender<TaskEvent>,
    pub(crate) active_runs: Mutex<HashMap<String, ActiveRunControl>>,
    #[cfg(test)]
    pub(crate) before_spawn_hook: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    #[cfg(test)]
    pub(crate) after_spawn_hook: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    pub(crate) broker_lock: Mutex<()>,
    pub(crate) run_slot_semaphore: Arc<Semaphore>,
    pub(crate) backend: atomium_runtime::BackendConfig,
    pub(crate) l3: crate::l3::Lifecycle,
}

impl DaemonState {
    /// Open daemon state with local isolated vault key file and in-memory keychain mock.
    /// Never touches the host macOS Login Keychain (safe for automated tests & Linux).
    pub fn open(db_path: &Path) -> Result<Self> {
        let base_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
        let vault_dir = base_dir.join("vault");
        let runs_dir = base_dir.join("runs");
        let key_provider = FileMasterKeyProvider::new(vault_dir.join(".master-key"));
        let keychain = Arc::new(InMemoryKeychainAdapter::new());
        Self::open_with_providers(db_path, &vault_dir, &runs_dir, &key_provider, keychain)
    }

    pub fn open_with_providers(
        db_path: &Path,
        vault_dir: &Path,
        runs_dir: &Path,
        master_key_provider: &dyn MasterKeyProvider,
        keychain: Arc<dyn KeychainAdapter>,
    ) -> Result<Self> {
        let broker_dir = std::env::var("ATOMIUM_BROKER_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                db_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join("broker")
            });
        Self::open_at(
            db_path,
            vault_dir,
            runs_dir,
            &broker_dir,
            master_key_provider,
            keychain,
        )
    }

    /// Probe recovery must never inherit the business broker override or a system opener.
    pub(crate) fn open_probe(root: &Path) -> Result<Self> {
        let vault = root.join("vault");
        Self::open_at(
            &root.join("state.sqlite"),
            &vault,
            &root.join("runs"),
            &root.join("broker"),
            &atomium_core::InMemoryMasterKeyProvider::random(),
            Arc::new(InMemoryKeychainAdapter::new()),
        )
    }

    fn open_at(
        db_path: &Path,
        vault_dir: &Path,
        runs_dir: &Path,
        broker_dir: &Path,
        master_key_provider: &dyn MasterKeyProvider,
        keychain: Arc<dyn KeychainAdapter>,
    ) -> Result<Self> {
        fs::create_dir_all(runs_dir)?;
        fs::set_permissions(runs_dir, fs::Permissions::from_mode(0o700))?;

        let leases = LeaseManager::open(db_path)?;
        let profiles = ProfileStore::open(db_path)?;
        let runs = RunStore::open(db_path)?;
        let panic_latched = runs.panic_latched()?;
        let approvals = ApprovalStore::open(db_path)?;
        let broker = WorkspaceBroker::open(db_path, broker_dir)?;
        broker.recover_unpublished_trees()?;
        let vault = EncryptedVault::with_provider(vault_dir, master_key_provider)?;

        // 1. Terminate any orphaned run process groups left behind by a crashed daemon BEFORE
        //    reclaiming leases or marking runs Interrupted (verified with proc_start to avoid PID reuse).
        match crate::portal::cleanup_stale_sockets(runs_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(error) => return Err(error.into()),
        }
        let l3 = crate::l3::recover(runs_dir, &runs, &broker, panic_latched)?;
        let incomplete = runs.list_incomplete_runs_with_child()?;
        for item in incomplete {
            if l3.get(&item.record.run_id).is_some() {
                continue;
            }
            if let Some(session_id) = &item.record.session_id {
                runs.revoke_portal_sessions(&[(
                    item.record.run_id.clone(),
                    session_id.clone(),
                    vec![],
                )])?;
            }
            if let Some(pgid) = item.child_pgid {
                let proc_start = item.child_proc_start.unwrap_or(0);
                if pgid > 0 && is_process_alive(pgid, proc_start) {
                    atomium_runtime::kill_orphaned_process_group_sync(pgid);
                }
            }
            let orphan_dir = runs_dir.join(&item.record.run_id);
            if orphan_dir.exists() {
                let _ = fs::remove_dir_all(&orphan_dir);
            }
            if panic_latched || item.record.reason.as_deref() == Some("daemon_panic") {
                let processes_verified = item
                    .child_pgid
                    .is_none_or(|pgid| !atomium_runtime::process_group_alive(pgid));
                let mut record = item.record;
                record.cleanup_verified = !orphan_dir.exists() && processes_verified;
                record.status = if record.cleanup_verified {
                    atomium_protocol::TaskStatus::Stopped
                } else {
                    atomium_protocol::TaskStatus::CleanupUnverified
                };
                record.reason = Some("daemon_panic".into());
                record.updated_at_ms = now_ms();
                runs.finalize_panic(&record, false)?;
            } else {
                let _ = runs.clear_child_process(&item.record.run_id);
            }
        }

        // 2. Reclaim stale leases from crashed daemon/processes and mark interrupted runs.
        let _ = leases.reclaim_stale_leases(Some(&profiles))?;
        let _ = runs.mark_incomplete_runs_interrupted("daemon_restarted")?;

        let (event_tx, _) = broadcast::channel(EVENT_BROADCAST_CAPACITY);

        // 3. Roll back interrupted broker exports before accepting new work. If rollback itself
        // fails, persist a system event and leave the workspace in export_inconsistent state.
        for (workspace_id, reason) in broker.recover_interrupted_exports() {
            let detail = format!(
                "workspace {workspace_id} export recovery failed and is marked export_inconsistent: {reason}"
            );
            if let Ok(ev) = leases.append_event(
                "system",
                &TaskEventPayload::PolicyDenied {
                    category: "export_inconsistent".into(),
                    detail,
                },
            ) {
                let _ = event_tx.send(ev);
            }
        }

        Ok(Self {
            portals: Default::default(),
            isolation: crate::isolation::IsolationState::default(),
            #[cfg(test)]
            probe_outcome_injector: std::sync::Mutex::new(None),
            #[cfg(test)]
            policy_render_injector: std::sync::Mutex::new(None),
            panic_latched: std::sync::atomic::AtomicBool::new(panic_latched),
            panic_persisted: std::sync::atomic::AtomicBool::new(panic_latched),
            spawn_gate: Mutex::new(()),
            panic_gate: Mutex::new(()),
            panic_finalize_gate: Mutex::new(None),
            preflight_runs: Mutex::new(HashMap::new()),
            pending_runs: Mutex::new(HashMap::new()),
            panic_cleanup: std::sync::Mutex::new(HashMap::new()),
            panic_cleanup_worker: std::sync::atomic::AtomicBool::new(false),
            leases,
            profiles,
            runs,
            approvals,
            broker,
            vault,
            keychain,
            runs_dir: runs_dir.to_path_buf(),
            event_tx,
            active_runs: Mutex::new(HashMap::new()),
            #[cfg(test)]
            before_spawn_hook: Mutex::new(None),
            #[cfg(test)]
            after_spawn_hook: Mutex::new(None),
            broker_lock: Mutex::new(()),
            run_slot_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_RUNS)),
            backend: atomium_runtime::BackendConfig::MacOsSeatbelt,
            l3,
        })
    }

    /// 开发/测试专用：允许 runs.start 在没有隔离后端时直接以干净环境运行子进程。
    /// 只能由守护进程启动方开启（`ATOMIUM_DEV_UNSANDBOXED=1`），RPC 调用方无法请求。
    pub fn with_unsandboxed_dev_mode(mut self, enabled: bool) -> Self {
        self.backend = if enabled {
            atomium_runtime::BackendConfig::UnsandboxedDev
        } else {
            atomium_runtime::BackendConfig::MacOsSeatbelt
        };
        self
    }

    pub fn with_l3_linux_vm(mut self, config: atomium_runtime::L3VmConfig) -> Self {
        self.backend = atomium_runtime::BackendConfig::L3LinuxVm(config);
        self
    }
    pub(crate) fn is_dev(&self) -> bool {
        matches!(self.backend, atomium_runtime::BackendConfig::UnsandboxedDev)
    }
    pub(crate) fn l3_config(&self) -> Option<&atomium_runtime::L3VmConfig> {
        match &self.backend {
            atomium_runtime::BackendConfig::L3LinuxVm(c) => Some(c),
            _ => None,
        }
    }

    pub(crate) fn select_runtime_backend(
        &self,
    ) -> std::result::Result<Arc<dyn RuntimeBackend>, &'static str> {
        if self.l3_config().is_some() {
            return Err("L3 requires a VM lifecycle handle");
        }
        atomium_runtime::select_runtime_backend(self.is_dev())
    }

    pub async fn register_pending_approval(&self, req: ApprovalRequest) {
        if let Err(err) = self.approvals.insert(&req) {
            tracing::warn!(error = %err, approval_id = %req.approval_id, "failed to persist pending approval");
        }
    }

    pub(crate) fn broadcast_event(&self, event: TaskEvent) {
        let _ = self.event_tx.send(event);
    }

    pub fn register_pending_approval_checked(&self, req: &ApprovalRequest) -> Result<()> {
        self.approvals.insert(req)
    }

    pub fn emit_event(&self, run_id: &str, payload: &TaskEventPayload) -> Result<TaskEvent> {
        let ev = self.leases.append_run_event(run_id, payload)?;
        let _ = self.event_tx.send(ev.clone());
        Ok(ev)
    }

    pub fn subscribe_live_events(&self) -> broadcast::Receiver<TaskEvent> {
        self.event_tx.subscribe()
    }

    pub fn leases(&self) -> &LeaseManager {
        &self.leases
    }

    pub fn profiles(&self) -> &ProfileStore {
        &self.profiles
    }

    pub fn runs(&self) -> &RunStore {
        &self.runs
    }

    pub fn approvals(&self) -> &ApprovalStore {
        &self.approvals
    }

    pub fn broker(&self) -> &WorkspaceBroker {
        &self.broker
    }

    pub fn vault(&self) -> &EncryptedVault {
        &self.vault
    }

    pub fn keychain(&self) -> &Arc<dyn KeychainAdapter> {
        &self.keychain
    }

    /// Reconcile a HostKeychainSlot's current value back into the Vault for `prev_profile_id`
    /// if the credential was refreshed in place and the profile is not marked DirtyReconcile.
    pub(crate) fn writeback_host_slot_if_refreshed(
        &self,
        prev_profile_id: &str,
        service: &str,
        account: &str,
    ) -> Result<bool> {
        let Some(mut prev_profile) = self.profiles.get(prev_profile_id)? else {
            return Ok(false);
        };
        if prev_profile.state == ProfileState::DirtyReconcile {
            return Ok(false);
        }
        let CredentialSpec::OauthSnapshot {
            vault_blob_id,
            snapshot_version,
            content_digest,
            ..
        } = &mut prev_profile.credential
        else {
            return Ok(false);
        };

        let Some(current_raw) = self.keychain.read_generic_password(service, account)? else {
            return Ok(false);
        };
        if current_raw.is_empty() {
            return Ok(false);
        }
        let decoded = decode_agy_oauth_for_file(&current_raw)?;
        let new_digest = EncryptedVault::digest_hex(&decoded);
        if new_digest == *content_digest {
            return Ok(false);
        }
        let before_bytes = self.vault.read_blob(vault_blob_id)?;
        if !agy_oauth_writeback_identity_matches(&before_bytes, &decoded) {
            return Ok(false);
        }

        let written_digest = self.vault.write_blob(vault_blob_id, &decoded)?;
        *snapshot_version += 1;
        *content_digest = written_digest;
        self.profiles.upsert(&prev_profile)?;
        Ok(true)
    }

    pub(crate) fn build_subscription_summary(
        &self,
        profile: &IdentityProfile,
        active_leases: &[atomium_core::ActiveLease],
    ) -> SubscriptionSummary {
        let (storage_mode, snapshot_version, content_digest, active_host_slot) =
            match &profile.credential {
                CredentialSpec::OauthSnapshot {
                    mode,
                    snapshot_version,
                    content_digest,
                    ..
                } => {
                    let is_active = match mode {
                        OAuthStorageMode::HostKeychainSlot { service, account } => {
                            self.runs
                                .get_active_host_slot(&host_slot_key(service, account))
                                .ok()
                                .flatten()
                                .as_deref()
                                == Some(profile.id.as_str())
                        }
                        OAuthStorageMode::IsolatedFile { .. } => false,
                    };
                    (
                        Some(mode.clone()),
                        Some(*snapshot_version),
                        Some(content_digest.clone()),
                        is_active,
                    )
                }
                _ => (None, None, None, false),
            };

        let oauth_key = format!("profile:{}:oauth", profile.id);
        let cred_key = format!("profile:{}:cred", profile.id);
        let held: Vec<String> = active_leases
            .iter()
            .filter(|l| l.resource_key == oauth_key || l.resource_key == cred_key)
            .map(|l| {
                format!(
                    "{} (run={}, pid={})",
                    l.resource_key, l.run_id, l.holder_pid
                )
            })
            .collect();

        SubscriptionSummary {
            profile_id: profile.id.clone(),
            display_name: profile.display_name.clone(),
            agent_kind: profile.agent_kind.clone(),
            state: profile.state.clone(),
            storage_mode,
            snapshot_version,
            content_digest,
            upstream_proxy_id: profile.egress.upstream_proxy_id.clone(),
            active_host_slot,
            active_leases: held,
        }
    }
}

pub fn default_socket_path() -> PathBuf {
    std::env::var("ATOMIUM_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("atomiumd.sock"))
}

pub fn default_db_path() -> PathBuf {
    std::env::var("ATOMIUM_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("atomiumd.sqlite"))
}

fn wal_checkpoint_allowed(state: &DaemonState) -> bool {
    let Ok(_gate) = state.spawn_gate.try_lock() else {
        return false;
    };
    if state
        .panic_latched
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return false;
    }
    let Ok(preflight) = state.preflight_runs.try_lock() else {
        return false;
    };
    let Ok(pending) = state.pending_runs.try_lock() else {
        return false;
    };
    let Ok(active) = state.active_runs.try_lock() else {
        return false;
    };
    preflight.is_empty() && pending.is_empty() && active.is_empty() && state.l3.idle_for_wal()
}

async fn checkpoint_wal_if_idle(state: Arc<DaemonState>) -> Result<Option<bool>> {
    tokio::task::spawn_blocking(move || {
        // Observe idleness after entering the blocking pool. SQLite I/O must never hold C.5 locks.
        if !wal_checkpoint_allowed(&state) {
            return Ok(None);
        }
        state.runs.checkpoint_idle_wal().map(Some)
    })
    .await
    .expect("WAL maintenance worker failed")
}

async fn maintain_idle_wal(state: Arc<DaemonState>, period: std::time::Duration) {
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        match checkpoint_wal_if_idle(state.clone()).await {
            Ok(outcome) => tracing::debug!(completed = ?outcome, "idle WAL maintenance checked"),
            Err(_) => tracing::warn!("idle WAL checkpoint failed"),
        }
    }
}

pub async fn run_daemon() -> Result<()> {
    crate::logging::prepare_bootstrap()?;
    let sock_path = default_socket_path();
    atomium_runtime::probes::validate_control_socket_path(&sock_path)?;
    let db_path = default_db_path();
    let _instance_locks = crate::instance_lock::InstanceLocks::acquire(&db_path, &sock_path)?;

    crate::logging::init()?;
    let state = {
        let base_dir = db_path.parent().unwrap_or_else(|| Path::new("."));
        let vault_dir = std::env::var("ATOMIUM_VAULT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("vault"));
        let runs_dir = std::env::var("ATOMIUM_RUNS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("runs"));

        #[cfg(target_os = "macos")]
        let use_macos_keychain = std::env::var("ATOMIUM_USE_MACOS_KEYCHAIN")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        #[cfg(target_os = "macos")]
        let state = if use_macos_keychain {
            let provider = atomium_core::macos_keychain_master_key_provider();
            let keychain = Arc::new(atomium_core::MacOsKeychainAdapter::new());
            DaemonState::open_with_providers(&db_path, &vault_dir, &runs_dir, &provider, keychain)?
        } else {
            let provider = FileMasterKeyProvider::new(vault_dir.join(".master-key"));
            let keychain = Arc::new(atomium_core::MacOsKeychainAdapter::new());
            DaemonState::open_with_providers(&db_path, &vault_dir, &runs_dir, &provider, keychain)?
        };

        #[cfg(not(target_os = "macos"))]
        let state = {
            let provider = FileMasterKeyProvider::new(vault_dir.join(".master-key"));
            let keychain = Arc::new(InMemoryKeychainAdapter::new());
            DaemonState::open_with_providers(&db_path, &vault_dir, &runs_dir, &provider, keychain)?
        };

        let unsandboxed_dev_mode = std::env::var("ATOMIUM_DEV_UNSANDBOXED")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if unsandboxed_dev_mode {
            tracing::warn!("ATOMIUM_DEV_UNSANDBOXED=1: runs execute WITHOUT an isolation backend");
        }
        let mut state = state.with_unsandboxed_dev_mode(unsandboxed_dev_mode);
        if let Some(path) = std::env::var_os("ATOMIUM_L3_MANIFEST") {
            anyhow::ensure!(
                !unsandboxed_dev_mode,
                "conflicting daemon isolation settings"
            );
            state = state.with_l3_linux_vm(atomium_runtime::L3VmConfig::from_manifest(path.into()));
        }
        if state.l3_config().is_some() {
            state.portals.opener = Some(Arc::new(crate::portal::SystemOpener));
        } else {
            let executable = std::env::current_exe()?.with_file_name("atomium-portal");
            match crate::portal::portal_parent(&state.runs_dir) {
                Err(error) => {
                    state.portals.unavailable = Some(if error.1 == "portal_dir_insecure" {
                        "portal_dir_insecure"
                    } else {
                        "portal_path_too_long"
                    });
                }
                Ok(_) => match crate::portal::Shim::install(&state.runs_dir, &executable) {
                    Ok(shim) => {
                        state.portals.shim = Some(shim);
                        state.portals.opener = Some(Arc::new(crate::portal::SystemOpener));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        state.portals.unavailable = Some("atomium-portal binary missing");
                    }
                    Err(_) => anyhow::bail!("portal shim could not be installed safely"),
                },
            }
        }
        Arc::new(state)
    };

    crate::l3::start_reaper(&state);
    let listener = bind_socket(&sock_path)?;
    crate::isolation::begin_live(&state, sock_path.clone()).await;

    tracing::info!("atomiumd listening on 0600 unix socket");

    tokio::select! {
        result = serve_listener(listener, state.clone()) => result,
        () = maintain_idle_wal(state, std::time::Duration::from_secs(60)) => unreachable!(),
    }
}

#[cfg(test)]
pub(crate) fn test_socket_temp_dir(prefix: &str) -> PathBuf {
    let short = &prefix[..prefix.len().min(4)];
    let suffix = &uuid::Uuid::now_v7().simple().to_string()[20..];
    let name = format!("{short}-{suffix}");
    let env_tmp = std::env::temp_dir();
    let canon = std::fs::canonicalize(&env_tmp).unwrap_or_else(|_| env_tmp.clone());
    let base = if canon
        .join(&name)
        .join("runs/p/000000000000.s")
        .as_os_str()
        .len()
        <= 103
    {
        env_tmp
    } else {
        PathBuf::from("/tmp")
    };
    base.join(name)
}

#[cfg(test)]
mod wal_tests {
    use super::*;
    use atomium_core::sqlite_security::SecureSqliteConnection;

    #[tokio::test]
    async fn checkpoint_reclaims_real_wal_and_preserves_redaction() {
        let root = test_socket_temp_dir("wal");
        fs::create_dir(&root).unwrap();
        let db = root.join("state.sqlite");
        let wal = root.join("state.sqlite-wal");
        let state = Arc::new(DaemonState::open(&db).unwrap());
        let conn = SecureSqliteConnection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE bulk(payload BLOB)")
            .unwrap();
        for _ in 0..4 {
            conn.execute_batch("BEGIN; INSERT INTO bulk VALUES (zeroblob(1048576)); COMMIT;")
                .unwrap();
        }
        let canary = format!("fixture-{}", uuid::Uuid::now_v7());
        let redactor = crate::redact::SecretRedactor::from_secret_bytes(canary.as_bytes());
        crate::redact::emit_bounded_log_line(
            &state, "wal-test", "stdout", &canary, &redactor, &mut 0, &mut false,
        );
        let contains = |path: &Path, text: &str| {
            let bytes = fs::read(path).unwrap();
            bytes.windows(text.len()).any(|s| s == text.as_bytes())
        };
        let marker = redactor.redact(&canary);
        assert!(contains(&wal, &marker));
        assert!(!contains(&wal, &canary) && !contains(&db, &canary));
        assert!(fs::metadata(&wal).unwrap().len() > 0);
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert_eq!(
            checkpoint_wal_if_idle(state.clone()).await.unwrap(),
            Some(false)
        );
        conn.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            checkpoint_wal_if_idle(state.clone()).await.unwrap(),
            Some(true)
        );
        assert_eq!(fs::metadata(&wal).unwrap().len(), 0);
        assert!(contains(&db, &marker));
        assert!(!contains(&db, &canary));
        for path in [&db, &wal] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(conn);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn checkpoint_skips_active_runs_locks_and_panic() {
        let root = test_socket_temp_dir("wal-idle");
        fs::create_dir(&root).unwrap();
        let db = root.join("state.sqlite");
        let wal = root.join("state.sqlite-wal");
        let state = Arc::new(DaemonState::open(&db).unwrap());
        let conn = SecureSqliteConnection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE bulk(payload BLOB); INSERT INTO bulk VALUES (zeroblob(1024));",
        )
        .unwrap();
        let wal_bytes = fs::metadata(&wal).unwrap().len();
        assert!(wal_bytes > 0);
        {
            let _guard = state.spawn_gate.lock().await;
            assert_eq!(checkpoint_wal_if_idle(state.clone()).await.unwrap(), None);
        }
        for registry in [&state.preflight_runs, &state.pending_runs] {
            let mut guard = registry.lock().await;
            assert_eq!(checkpoint_wal_if_idle(state.clone()).await.unwrap(), None);
            let control = PendingRunControl {
                cancel: watch::channel(false).0,
                done: watch::channel(false).0,
                terminal: watch::channel(None).0,
            };
            guard.insert("pending".into(), control);
            drop(guard);
            assert_eq!(checkpoint_wal_if_idle(state.clone()).await.unwrap(), None);
            registry.lock().await.clear();
        }
        {
            let mut active = state.active_runs.lock().await;
            assert_eq!(checkpoint_wal_if_idle(state.clone()).await.unwrap(), None);
            active.insert(
                "active".into(),
                ActiveRunControl {
                    cancel_in_progress: false,
                    cancel_tx: watch::channel(None).0,
                    egress_handle: Arc::new(Mutex::new(None)),
                    done_notify: Arc::new(Notify::new()),
                    terminal: watch::channel(None).0,
                    workspace_dir: root.join("workspace"),
                },
            );
        }
        assert_eq!(checkpoint_wal_if_idle(state.clone()).await.unwrap(), None);
        state.active_runs.lock().await.clear();
        state
            .panic_latched
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(checkpoint_wal_if_idle(state.clone()).await.unwrap(), None);
        state
            .panic_latched
            .store(false, std::sync::atomic::Ordering::SeqCst);
        state.l3.reserve("preparing".into()).unwrap();
        assert_eq!(checkpoint_wal_if_idle(state.clone()).await.unwrap(), None);
        assert_eq!(fs::metadata(&wal).unwrap().len(), wal_bytes);
        drop(conn);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn maintenance_recovers_after_failure_and_stops_scheduling_when_cancelled() {
        let root = test_socket_temp_dir("wal-timer");
        fs::create_dir(&root).unwrap();
        let db = root.join("state.sqlite");
        let wal = root.join("state.sqlite-wal");
        let state = Arc::new(DaemonState::open(&db).unwrap());
        let conn = SecureSqliteConnection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE bulk(payload BLOB); INSERT INTO bulk VALUES (zeroblob(1024));",
        )
        .unwrap();
        assert!(fs::metadata(&wal).unwrap().len() > 0);
        let parked = root.with_extension("parked");
        fs::rename(&root, &parked).unwrap();
        assert!(checkpoint_wal_if_idle(state.clone()).await.is_err());
        let worker = tokio::spawn(maintain_idle_wal(
            state.clone(),
            std::time::Duration::from_millis(20),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert!(!worker.is_finished());
        fs::rename(&parked, &root).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while fs::metadata(&wal).unwrap().len() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        // Cancelling the future stops new rounds. A running blocking checkpoint drains naturally.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while Arc::strong_count(&state) != 1 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        conn.execute_batch("INSERT INTO bulk VALUES (zeroblob(1024));")
            .unwrap();
        let wal_bytes = fs::metadata(&wal).unwrap().len();
        assert!(wal_bytes > 0);
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert_eq!(fs::metadata(&wal).unwrap().len(), wal_bytes);
        drop(conn);
        fs::remove_dir_all(root).unwrap();
    }
}
