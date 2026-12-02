use crate::{
    rpc::RpcErr,
    state::{now_ms, DaemonState},
};
use atomium_protocol::{
    CapabilitiesReport, DaemonCapabilities, LaunchMode, PrivacyItem, PrivacyMatrix,
    PrivacyProbeResult, PrivacyStatus, ProbeCacheInfo, ProbeEvidence,
};
use atomium_runtime::{
    probes::{MANDATORY_PROBE_IDS, PROBE_TIMEOUT},
    RuntimeBackend,
};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use tokio::sync::Mutex;

const L3_IDS: [&str; 12] = [
    "P01", "P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10", "P11", "P12",
];
fn ids(state: &DaemonState) -> &'static [&'static str] {
    if state.l3_config().is_some() {
        &L3_IDS
    } else {
        &MANDATORY_PROBE_IDS
    }
}

const CACHE_TTL_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CacheKey {
    os_build: String,
    template: String,
    backend: String,
    control_socket: Option<PathBuf>,
    l3_manifest: Option<String>,
}

#[derive(Clone)]
struct Cache {
    key: CacheKey,
    report: CapabilitiesReport,
    evidence: Vec<ProbeEvidence>,
    full_at: i64,
}

pub(crate) struct IsolationState {
    cache: RwLock<Option<Cache>>,
    pub(crate) probe_gate: Arc<Mutex<()>>,
    control_socket: OnceLock<PathBuf>,
    full_generation: std::sync::atomic::AtomicU64,
}

impl Default for IsolationState {
    fn default() -> Self {
        Self {
            cache: RwLock::new(None),
            probe_gate: Arc::new(Mutex::new(())),
            control_socket: OnceLock::new(),
            full_generation: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
impl IsolationState {
    pub(crate) fn cache_for_test_clear(&self) {
        *self.cache.write().unwrap() = None;
    }
    pub(crate) fn cache_for_test_empty(&self) -> bool {
        self.cache.read().unwrap().is_none()
    }
}

fn launch_mode() -> LaunchMode {
    if unsafe { libc::getppid() } == 1
        && std::env::var("XPC_SERVICE_NAME").as_deref() == Ok("io.atomium.daemon")
    {
        LaunchMode::LaunchAgent
    } else if unsafe { libc::getppid() } > 1 {
        LaunchMode::Terminal
    } else {
        LaunchMode::Unknown
    }
}

async fn key(state: &DaemonState) -> anyhow::Result<CacheKey> {
    let os_build = if cfg!(target_os = "macos") {
        static BUILD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        match BUILD.get() {
            Some(build) => build.clone(),
            None => {
                let build = atomium_runtime::probes::os_build().await?;
                BUILD.get_or_init(|| build).clone()
            }
        }
    } else {
        std::env::consts::OS.into()
    };
    let l3_identity = if let Some(cfg) = state.l3_config() {
        let cfg = cfg.clone();
        Some(
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                Ok((
                    cfg.identity().ok(),
                    atomium_runtime::l3::daemon_image_digest()?,
                ))
            })
            .await??,
        )
    } else {
        None
    };
    Ok(CacheKey {
        l3_manifest: l3_identity.as_ref().and_then(|v| v.0.clone()),
        os_build,
        template: match l3_identity {
            Some((manifest, daemon)) => format!(
                "l3:{daemon}:{}:{}:zero-nic-v1:probes-v1",
                std::env::consts::ARCH,
                manifest.as_deref().unwrap_or("unverified")
            ),
            None => atomium_runtime::probes::sbpl_template_digest(),
        },
        backend: format!(
            "{}:{}",
            if state.l3_config().is_some() {
                "l3-linux-vm"
            } else if state.is_dev() {
                "unsandboxed-dev"
            } else if cfg!(target_os = "macos") {
                "macos-seatbelt"
            } else {
                "linux-container-stub"
            },
            env!("CARGO_PKG_VERSION")
        ),
        control_socket: state.isolation.control_socket.get().cloned(),
    })
}

fn all_passed(cache: &Cache, current: &CacheKey, at: i64) -> bool {
    cache.key == *current
        && at >= cache.full_at
        && at - cache.full_at < CACHE_TTL_MS
        && (!current.backend.starts_with("l3-linux-vm:") || current.l3_manifest.is_some())
        && (if current.backend.starts_with("l3-linux-vm:") {
            L3_IDS.as_slice()
        } else {
            MANDATORY_PROBE_IDS.as_slice()
        })
        .iter()
        .all(|id| {
            cache.evidence.iter().any(|e| {
                e.probe_id == *id
                    && e.passed
                    && e.evidence_at_ms
                        .is_some_and(|t| t <= at && at - t < CACHE_TTL_MS)
            })
        })
}

fn publish(
    cache: &mut Option<Cache>,
    current: &CacheKey,
    report: &CapabilitiesReport,
    evidence: &[ProbeEvidence],
    at: i64,
    full: bool,
) {
    if full || cache.as_ref().is_none_or(|cache| cache.key != *current) {
        *cache = Some(Cache {
            key: current.clone(),
            report: report.clone(),
            evidence: evidence.to_vec(),
            full_at: if full { at } else { 0 },
        });
    } else {
        let cache = cache.as_mut().expect("existing cache");
        for item in evidence {
            cache.evidence.retain(|old| old.probe_id != item.probe_id);
            cache.evidence.push(item.clone());
        }
    }
}

fn probe_budget(state: &DaemonState) -> std::time::Duration {
    if state.l3_config().is_some() {
        std::time::Duration::from_secs(55)
    } else {
        PROBE_TIMEOUT
    }
}

fn l3_report(key: &CacheKey) -> CapabilitiesReport {
    CapabilitiesReport {
        schema_version: "atomium-capabilities-v1".into(),
        os: std::env::consts::OS.into(),
        os_version: key.os_build.clone(),
        os_build: Some(key.os_build.clone()),
        sbpl_template_digest: None,
        backend: "l3-linux-vm".into(),
        file_isolation: "unverified".into(),
        egress_enforcement: "unverified".into(),
        keychain_isolation: "unverified".into(),
        location_blocked: "unverified".into(),
        timezone_policy: "default_configured".into(),
        notes: vec!["L3 business admission requires the complete live probe suite.".into()],
    }
}

fn error(message: impl ToString) -> RpcErr {
    (-32000, message.to_string(), None)
}

async fn refresh_locked(
    state: &Arc<DaemonState>,
    selected: Option<&[String]>,
) -> Result<PrivacyProbeResult, RpcErr> {
    let current = key(state).await.map_err(error)?;
    let probe = async {
        #[cfg(test)]
        let injected = state
            .probe_outcome_injector
            .lock()
            .expect("probe injector poisoned")
            .clone();
        #[cfg(test)]
        if let Some(injected) = injected {
            let mut report = atomium_runtime::LinuxContainerStubBackend.probe().await?.0;
            report.backend = "test-injected".into();
            let evidence = ids(state)
                .iter()
                .filter(|id| selected.is_none_or(|ids| ids.iter().any(|selected| selected == **id)))
                .map(|id| ProbeEvidence {
                    probe_id: (*id).into(),
                    passed: !injected.failed_probe_ids.iter().any(|failed| failed == *id),
                    expected: "injected mandatory result".into(),
                    actual: "injected".into(),
                    exit_code: Some(0),
                    detail: String::new(),
                    mandatory: Some(true),
                    evidence_at_ms: Some(now_ms()),
                })
                .collect();
            return Ok((report, evidence));
        }

        if let Some(cfg) = state.l3_config() {
            let mut boot = false;
            if selected.is_none_or(|set| set.iter().any(|id| id == "P01")) {
                if let Some(manifest) = &current.l3_manifest {
                    boot = crate::l3::measure_boot(state, cfg.clone(), manifest.clone()).await;
                }
            }
            let report = l3_report(&current);
            let evidence = L3_IDS
                .iter()
                .filter(|id| selected.is_none_or(|set| set.iter().any(|s| s == **id)))
                .map(|id| ProbeEvidence {
                    probe_id: id.to_string(),
                    // A positive boot control does not establish the P01 rejection challenges.
                    passed: false,
                    expected: "verified L3 host observation".into(),
                    actual: if *id == "P01" && boot {
                        "positive control verified: pinned boot, device policy, guest probe and shutdown"
                    } else {
                        "no valid live measurement"
                    }
                    .into(),
                    mandatory: Some(true),
                    evidence_at_ms: (*id == "P01" && boot).then(now_ms),
                    exit_code: None,
                    detail: String::new(),
                })
                .collect();
            return Ok((report, evidence));
        }
        if cfg!(target_os = "macos") && !state.is_dev() {
            match selected {
                Some(ids) => {
                    atomium_runtime::probes::strong_probe_selected(
                        state.isolation.control_socket.get().map(|p| p.as_path()),
                        ids,
                    )
                    .await
                }
                None => {
                    atomium_runtime::probes::strong_probe(
                        state.isolation.control_socket.get().map(|p| p.as_path()),
                    )
                    .await
                }
            }
        } else if state.is_dev() {
            atomium_runtime::UnsandboxedDevBackend.probe().await
        } else {
            atomium_runtime::LinuxContainerStubBackend.probe().await
        }
    };
    let result = tokio::time::timeout(probe_budget(state), probe).await;
    let (mut report, evidence) = match result {
        Ok(Ok(value)) => value,
        failure => {
            tracing::warn!(
                timed_out = failure.is_err(),
                "isolation probe execution failed"
            );
            let mut report = atomium_runtime::LinuxContainerStubBackend
                .probe()
                .await
                .map_err(error)?
                .0;
            report.backend = current
                .backend
                .split(':')
                .next()
                .expect("backend identity")
                .into();
            report.os_build = Some(current.os_build.clone());
            report.sbpl_template_digest = Some(current.template.clone());
            let ids = selected
                .map(|ids| ids.iter().map(String::as_str).collect::<Vec<_>>())
                .unwrap_or_else(|| ids(state).to_vec());
            let evidence = ids
                .into_iter()
                .map(|id| ProbeEvidence {
                    probe_id: id.into(),
                    passed: false,
                    expected: "mandatory isolation probe executes successfully".into(),
                    actual: "probe execution failed or timed out".into(),
                    exit_code: None,
                    detail: String::new(),
                    mandatory: Some(true),
                    evidence_at_ms: Some(now_ms()),
                })
                .collect();
            (report, evidence)
        }
    };
    if state.l3_config().is_some() {
        report = l3_report(&current);
    }
    let at = now_ms();
    let mut guard = state
        .isolation
        .cache
        .write()
        .expect("isolation cache poisoned");
    publish(
        &mut guard,
        &current,
        &report,
        &evidence,
        at,
        selected.is_none(),
    );
    if selected.is_none() {
        state
            .isolation
            .full_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    let all_mandatory_passed = guard
        .as_ref()
        .is_some_and(|cache| all_passed(cache, &current, at));
    Ok(PrivacyProbeResult {
        report,
        evidence,
        all_mandatory_passed,
        probed_at_ms: at,
    })
}

pub(crate) async fn refresh(
    state: &Arc<DaemonState>,
    selected: Option<Vec<String>>,
) -> Result<PrivacyProbeResult, RpcErr> {
    if selected.as_ref().is_some_and(|ids| {
        ids.iter()
            .any(|id| !self::ids(state).contains(&id.as_str()))
    }) {
        return Err((-32602, "unknown probe_id".into(), None));
    }
    let _guard = tokio::time::timeout(probe_budget(state), state.isolation.probe_gate.lock())
        .await
        .map_err(|_| error("isolation probe wait timed out"))?;
    refresh_locked(state, selected.as_deref()).await
}

pub(crate) async fn begin_live(state: &Arc<DaemonState>, path: PathBuf) {
    state
        .isolation
        .control_socket
        .set(path)
        .expect("control socket configured once");
    let guard = state.isolation.probe_gate.clone().lock_owned().await;
    let state = state.clone();
    tokio::spawn(async move {
        if let Err((_, message, _)) = refresh_locked(&state, None).await {
            tracing::warn!(error = %message, "startup isolation probes failed");
        }
        drop(guard);
    });
}

pub(crate) async fn ensure(state: &Arc<DaemonState>) -> Result<(), RpcErr> {
    if state
        .panic_latched
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Err(panic_error());
    }
    if state.is_dev() {
        return Ok(());
    }
    if state.l3_config().is_some() {
        return admitted_manifest(state).await.map(|_| ());
    }
    let generation = state
        .isolation
        .full_generation
        .load(std::sync::atomic::Ordering::SeqCst);
    let result = tokio::time::timeout(probe_budget(state), async {
        let _guard = state.isolation.probe_gate.lock().await;
        if state
            .panic_latched
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(panic_error());
        }
        let current = key(state)
            .await
            .map_err(|_| probe_error(ids(state).to_vec()))?;
        let valid = state
            .isolation
            .cache
            .read()
            .expect("isolation cache poisoned")
            .as_ref()
            .is_some_and(|c| all_passed(c, &current, now_ms()));
        let refreshed_while_waiting = state
            .isolation
            .full_generation
            .load(std::sync::atomic::Ordering::SeqCst)
            != generation;
        if !valid && !refreshed_while_waiting {
            refresh_locked(state, None)
                .await
                .map_err(|_| probe_error(ids(state).to_vec()))?;
        }
        let cache = state
            .isolation
            .cache
            .read()
            .expect("isolation cache poisoned");
        let passed = cache
            .as_ref()
            .is_some_and(|c| all_passed(c, &current, now_ms()));
        if passed && cfg!(target_os = "macos") {
            return Ok(());
        }
        let at = now_ms();
        let failed = ids(state)
            .iter()
            .filter(|id| {
                !cache.as_ref().is_some_and(|c| {
                    c.key == current
                        && c.evidence.iter().any(|e| {
                            e.probe_id == **id
                                && e.passed
                                && e.evidence_at_ms
                                    .is_some_and(|t| t <= at && at - t < CACHE_TTL_MS)
                        })
                })
            })
            .copied()
            .collect();
        Err(probe_error(failed))
    })
    .await
    .unwrap_or_else(|_| Err(probe_error(ids(state).to_vec())));
    if state
        .panic_latched
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        Err(panic_error())
    } else {
        result
    }
}

pub(crate) fn l3_evidence_current(state: &DaemonState, manifest: &str) -> bool {
    state
        .isolation
        .cache
        .read()
        .expect("isolation cache")
        .as_ref()
        .is_some_and(|cache| {
            cache.key.l3_manifest.as_deref() == Some(manifest)
                && all_passed(cache, &cache.key, now_ms())
        })
}

pub(crate) async fn admitted_manifest(state: &DaemonState) -> Result<String, RpcErr> {
    let current = key(state).await.map_err(|_| probe_error(L3_IDS.to_vec()))?;
    let cache = state.isolation.cache.read().expect("isolation cache");
    if cache
        .as_ref()
        .is_some_and(|c| all_passed(c, &current, now_ms()))
    {
        return current
            .l3_manifest
            .ok_or_else(|| probe_error(L3_IDS.to_vec()));
    }
    Err(probe_error(L3_IDS.to_vec()))
}

fn probe_error(failed: Vec<&str>) -> RpcErr {
    (
        -32003,
        "mandatory isolation probes failed".into(),
        Some(serde_json::json!({"kind":"isolation_probe_failed","failed_probe_ids":failed})),
    )
}

pub(crate) fn panic_error() -> RpcErr {
    (
        -32002,
        "daemon panic is latched".into(),
        Some(serde_json::json!({"kind":"panic_latched"})),
    )
}

pub(crate) async fn capabilities(state: &DaemonState) -> Result<DaemonCapabilities, RpcErr> {
    let current = key(state).await.map_err(error)?;
    let cache = state
        .isolation
        .cache
        .read()
        .expect("isolation cache poisoned")
        .clone();
    let fallback = if state.is_dev() {
        atomium_runtime::UnsandboxedDevBackend.probe().await
    } else {
        atomium_runtime::LinuxContainerStubBackend.probe().await
    }
    .map_err(error)?
    .0;
    let info = cache.as_ref().map(|c| ProbeCacheInfo {
        os_build: c.key.os_build.clone(),
        sbpl_template_digest: c.key.template.clone(),
        probed_at_ms: c.full_at,
        all_mandatory_passed: all_passed(c, &current, now_ms()),
    });
    let mut backend = cache
        .as_ref()
        .map(|cache| cache.report.clone())
        .unwrap_or(fallback);
    backend.backend = current
        .backend
        .split(':')
        .next()
        .expect("backend identity")
        .into();
    backend.notes = vec!["Privacy enforcement is based on current per-probe evidence.".into()];
    backend.os_build = Some(current.os_build.clone());
    if state.l3_config().is_some() {
        backend = l3_report(&current);
    } else {
        backend.sbpl_template_digest = Some(current.template.clone());
    }
    if !state.is_dev() && !info.as_ref().is_some_and(|info| info.all_mandatory_passed) {
        backend.file_isolation = "unverified".into();
        backend.egress_enforcement = "unverified".into();
    }
    if let Some(note) = state.portals.unavailable {
        backend.notes.push(note.into());
    }
    let methods = crate::rpc::CONTROL_METHODS
        .iter()
        .map(|m| (*m).into())
        .collect::<Vec<String>>();
    let portals = if state.portals.opener.is_some()
        && (state.l3_config().is_some() || state.portals.shim.is_some())
    {
        vec![atomium_protocol::PortalKind::UrlOpen]
    } else {
        vec![]
    };
    Ok(DaemonCapabilities {
        protocol_version: "1.3".into(),
        daemon_version: env!("CARGO_PKG_VERSION").into(),
        launch_mode: launch_mode(),
        backend,
        methods,
        deprecated: vec!["subscriptions.activate".into()],
        portals,
        panic_latched: state
            .panic_latched
            .load(std::sync::atomic::Ordering::SeqCst),
        probe_cache: info,
    })
}

pub(crate) async fn matrix(state: &DaemonState) -> Result<PrivacyMatrix, RpcErr> {
    matrix_with_mode(state, launch_mode()).await
}

async fn matrix_with_mode(state: &DaemonState, mode: LaunchMode) -> Result<PrivacyMatrix, RpcErr> {
    let current = key(state).await.map_err(error)?;
    let at = now_ms();
    let cache = state
        .isolation
        .cache
        .read()
        .expect("isolation cache poisoned");
    let valid = cache.as_ref().is_some_and(|c| all_passed(c, &current, at));
    let mut definitions = [
        ("host_files", Some("host_secret_read_denied")),
        ("keychain", None),
        ("tcc", None),
        ("clipboard", Some("pasteboard_read_denied")),
        ("hostname_model", None),
        ("serial_uuid_iokit", Some("iokit_identity_denied")),
        ("computer_name_scutil", None),
        (
            "network_lan_localhost",
            Some("unauthorized_localhost_denied"),
        ),
        ("location", None),
        ("host_username", None),
        ("timezone_lang", None),
    ];
    if state.l3_config().is_some() {
        for (item, probe) in &mut definitions {
            *probe = match *item {
                "host_files" => Some("P02"),
                "keychain"
                | "clipboard"
                | "hostname_model"
                | "serial_uuid_iokit"
                | "computer_name_scutil"
                | "host_username" => Some("P03"),
                "network_lan_localhost" => Some("P04"),
                _ => None,
            };
        }
    }
    let l3 = state.l3_config().is_some();
    let items = definitions
        .into_iter()
        .map(|(id, probe)| {
            let evidence = cache.as_ref().and_then(|cache| {
                cache
                    .evidence
                    .iter()
                    .find(|item| Some(item.probe_id.as_str()) == probe)
            });
            let host_visible = matches!(id, "host_username" | "computer_name_scutil")
                || (id == "tcc" && !matches!(mode, LaunchMode::LaunchAgent));
            let (status, note) = if !l3 && host_visible {
                (
                    PrivacyStatus::HostVisible,
                    "Visible in this host launch mode.",
                )
            } else if !l3 && id == "timezone_lang" {
                (
                    PrivacyStatus::DefaultOnly,
                    "仅环境变量级，按 Profile 设置，默认跟随本机",
                )
            } else if valid && evidence.is_some_and(|item| item.passed) {
                (
                    PrivacyStatus::Enforced,
                    "Current mandatory measurements passed.",
                )
            } else {
                (
                    PrivacyStatus::Unverified,
                    "Current mandatory measurements are incomplete.",
                )
            };
            PrivacyItem {
                item_id: id.into(),
                status,
                probe_id: probe.map(str::to_owned),
                evidence_at_ms: evidence.and_then(|item| item.evidence_at_ms),
                note: note.into(),
            }
        })
        .collect();
    Ok(PrivacyMatrix {
        items,
        os_build: current.os_build,
        launch_mode: mode,
        evaluated_at_ms: at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache_key() -> CacheKey {
        CacheKey {
            os_build: "test-os".into(),
            template: "sha256:test".into(),
            backend: "test:1".into(),
            l3_manifest: None,
            control_socket: Some("/tmp/test.sock".into()),
        }
    }

    async fn passing(at: i64) -> Cache {
        Cache {
            key: cache_key(),
            report: atomium_runtime::LinuxContainerStubBackend
                .probe()
                .await
                .unwrap()
                .0,
            evidence: MANDATORY_PROBE_IDS
                .iter()
                .map(|id| ProbeEvidence {
                    probe_id: (*id).into(),
                    passed: true,
                    expected: String::new(),
                    actual: String::new(),
                    exit_code: Some(0),
                    detail: String::new(),
                    mandatory: Some(true),
                    evidence_at_ms: Some(at),
                })
                .collect(),
            full_at: at,
        }
    }

    #[tokio::test]
    async fn l3_start_rejects_expired_cache_without_replacing_evidence() {
        let (root, state) = state();
        let state = Arc::new(Arc::try_unwrap(state).ok().unwrap().with_l3_linux_vm(
            atomium_runtime::L3VmConfig::from_manifest(crate::l3_tests::synthetic_manifest(&root)),
        ));
        *state.probe_outcome_injector.lock().unwrap() = Some(Default::default());
        refresh(&state, None).await.unwrap();
        state
            .isolation
            .cache
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .full_at -= CACHE_TTL_MS;
        let generation = state
            .isolation
            .full_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(ensure(&state).await.unwrap_err().0, -32003);
        assert_eq!(
            state
                .isolation
                .full_generation
                .load(std::sync::atomic::Ordering::SeqCst),
            generation
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn cache_identity_ttl_failures_and_partial_refresh_are_independent() {
        let at = 100_000;
        let mut cache = Some(passing(at).await);
        assert!(all_passed(cache.as_ref().unwrap(), &cache_key(), at));
        assert!(!all_passed(
            cache.as_ref().unwrap(),
            &cache_key(),
            at + CACHE_TTL_MS
        ));
        for changed in [
            CacheKey {
                os_build: "changed".into(),
                ..cache_key()
            },
            CacheKey {
                template: "changed".into(),
                ..cache_key()
            },
            CacheKey {
                backend: "changed".into(),
                ..cache_key()
            },
            CacheKey {
                control_socket: None,
                ..cache_key()
            },
        ] {
            assert!(!all_passed(cache.as_ref().unwrap(), &changed, at));
        }
        let mut failed = cache.as_ref().unwrap().evidence[0].clone();
        failed.passed = false;
        let report = cache.as_ref().unwrap().report.clone();
        publish(&mut cache, &cache_key(), &report, &[failed], at + 1, false);
        let other = cache.as_ref().unwrap().evidence[0].clone();
        publish(&mut cache, &cache_key(), &report, &[other], at + 2, false);
        assert_eq!(cache.as_ref().unwrap().full_at, at);
        assert!(!all_passed(cache.as_ref().unwrap(), &cache_key(), at + 2));
        assert!(cache
            .as_ref()
            .unwrap()
            .evidence
            .iter()
            .any(|e| e.probe_id == MANDATORY_PROBE_IDS[0] && !e.passed));
        let single = passing(at + 3).await.evidence.remove(0);
        publish(
            &mut cache,
            &cache_key(),
            &report,
            &[single],
            at + CACHE_TTL_MS,
            false,
        );
        assert!(!all_passed(
            cache.as_ref().unwrap(),
            &cache_key(),
            at + CACHE_TTL_MS
        ));
        let changed = CacheKey {
            template: "changed".into(),
            ..cache_key()
        };
        publish(&mut cache, &changed, &report, &[], at + 4, false);
        assert_eq!(cache.as_ref().unwrap().full_at, 0);
        assert!(!all_passed(cache.as_ref().unwrap(), &changed, at + 4));
    }

    fn state() -> (PathBuf, Arc<DaemonState>) {
        let root = std::env::temp_dir().join(format!("atomium-isolation-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&root).unwrap();
        let state = Arc::new(DaemonState::open(&root.join("state.sqlite")).unwrap());
        (root, state)
    }

    #[tokio::test]
    async fn readonly_methods_remain_available_and_panic_preempts_probe_wait() {
        let (root, state) = state();
        let gate = state.isolation.probe_gate.lock().await;
        let task_state = state.clone();
        let task = tokio::spawn(async move { ensure(&task_state).await });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        let caps = capabilities(&state).await.unwrap();
        assert_eq!(caps.protocol_version, "1.3");
        assert!(caps.portals.is_empty());
        assert!(caps.probe_cache.is_none());
        let privacy = matrix(&state).await.unwrap();
        assert_eq!(privacy.items.len(), 11);
        assert!(!privacy
            .items
            .iter()
            .any(|i| matches!(i.status, PrivacyStatus::Enforced)));
        let tcc = privacy.items.iter().find(|i| i.item_id == "tcc").unwrap();
        assert!(matches!(tcc.status, PrivacyStatus::HostVisible));
        state
            .panic_latched
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let rejected = ensure(&state).await.unwrap_err();
        assert_eq!(rejected.0, -32002);
        drop(gate);
        assert_eq!(task.await.unwrap().unwrap_err().0, -32002);
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn unknown_probe_ids_fail_before_execution_and_dev_reports_no_enforcement() {
        let (root, state) = state();
        assert_eq!(
            refresh(&state, Some(vec!["unknown".into()]))
                .await
                .unwrap_err()
                .0,
            -32602
        );
        drop(state);
        let dev = DaemonState::open(&root.join("state.sqlite"))
            .unwrap()
            .with_unsandboxed_dev_mode(true);
        let dev = Arc::new(dev);
        let result = refresh(&dev, None).await.unwrap();
        assert!(!result.all_mandatory_passed);
        assert!(result.evidence.is_empty());
        assert!(ensure(&dev).await.is_ok());
        drop(dev);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn launchagent_without_e5_stays_unverified_and_failed_evidence_downgrades_matrix() {
        let (root, state) = state();
        let at = now_ms();
        let mut cache = passing(at).await;
        cache.key = key(&state).await.unwrap();
        *state.isolation.cache.write().unwrap() = Some(cache);
        for mode in [LaunchMode::Terminal, LaunchMode::Unknown] {
            let matrix = matrix_with_mode(&state, mode).await.unwrap();
            assert!(matches!(
                matrix
                    .items
                    .iter()
                    .find(|item| item.item_id == "tcc")
                    .unwrap()
                    .status,
                PrivacyStatus::HostVisible
            ));
        }
        let matrix = matrix_with_mode(&state, LaunchMode::LaunchAgent)
            .await
            .unwrap();
        for (id, expected) in [
            ("host_username", "host_visible"),
            ("computer_name_scutil", "host_visible"),
            ("timezone_lang", "default_only"),
        ] {
            let item = matrix.items.iter().find(|item| item.item_id == id).unwrap();
            assert_eq!(serde_json::to_value(&item.status).unwrap(), expected);
            assert!(!matches!(item.status, PrivacyStatus::Enforced));
        }
        assert!(matches!(
            matrix
                .items
                .iter()
                .find(|item| item.item_id == "tcc")
                .unwrap()
                .status,
            PrivacyStatus::Unverified
        ));
        assert!(matches!(
            matrix
                .items
                .iter()
                .find(|item| item.item_id == "clipboard")
                .unwrap()
                .status,
            PrivacyStatus::Enforced
        ));
        state
            .isolation
            .cache
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .evidence[0]
            .passed = false;
        let matrix = matrix_with_mode(&state, LaunchMode::LaunchAgent)
            .await
            .unwrap();
        assert!(!matrix
            .items
            .iter()
            .any(|item| matches!(item.status, PrivacyStatus::Enforced)));
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn waiting_start_uses_completed_startup_failure_without_a_second_probe_round() {
        let (root, state) = state();
        *state.probe_outcome_injector.lock().unwrap() = Some(crate::state::ProbeOutcomeInjector {
            failed_probe_ids: vec![MANDATORY_PROBE_IDS[0].into()],
        });
        let gate = state.isolation.probe_gate.lock().await;
        let child_state = state.clone();
        let waiting = tokio::spawn(async move { ensure(&child_state).await });
        tokio::task::yield_now().await;
        let refreshed = refresh_locked(&state, None).await.unwrap();
        assert!(!refreshed.all_mandatory_passed);
        drop(gate);
        assert_eq!(waiting.await.unwrap().unwrap_err().0, -32003);
        assert_eq!(
            state
                .isolation
                .full_generation
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }
}
