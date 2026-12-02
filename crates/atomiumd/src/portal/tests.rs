use super::*;
use crate::redact::SecretRedactor;
use atomium_core::EncryptedVault;
use std::io::Write;
use std::sync::atomic::AtomicU32;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Barrier;

const RUN: &str = "run-portal-test";
const SESSION: &str = "ses-portal-test";

struct Mock {
    count: AtomicU32,
    wait: bool,
    expected_url: Option<&'static str>,
}

impl Opener for Mock {
    fn spawn(&self, spec: OpenerCommand) -> std::io::Result<Child> {
        assert_eq!(spec.program, "/usr/bin/open");
        assert_eq!(spec.args[0], "-u");
        if let Some(expected) = self.expected_url {
            assert!(
                spec.args[1] == expected,
                "opener URL differs from canonical fixture"
            );
        }
        assert!(spec.stdin_null);
        assert_eq!(spec.env[0], ("PATH", "/usr/bin:/bin".into()));
        assert_eq!(spec.env[1].0, "HOME");
        assert_eq!(spec.timeout, OPENER_TIMEOUT);
        self.count.fetch_add(1, Ordering::SeqCst);
        if self.wait {
            Command::new("/bin/sleep")
                .arg("60")
                .kill_on_drop(true)
                .spawn()
        } else {
            Command::new("/usr/bin/true").spawn()
        }
    }
}

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
    state: Arc<DaemonState>,
    mock: Arc<Mock>,
    redactor: Arc<SyncMutex<RunLogRedactor>>,
}

impl Fixture {
    async fn new(projection: Option<&str>, opener_waits: bool) -> Self {
        let root = std::env::temp_dir().join(format!(
            "pt-{}",
            &uuid::Uuid::now_v7().simple().to_string()[20..]
        ));
        let mut state = DaemonState::open(&root.join("s.db")).unwrap();
        let mock = Arc::new(Mock {
            count: AtomicU32::new(0),
            wait: opener_waits,
            expected_url: None,
        });
        state.portals.opener = Some(mock.clone());
        let state = Arc::new(state);
        let socket = portal_parent(&state.runs_dir)
            .unwrap()
            .join("ffffffffffff.s");
        let portal = BoundPortal::bind(&atomium_runtime::PortalPolicy {
            socket: socket.clone(),
            executables: vec![],
        })
        .unwrap();
        let redactor = Arc::new(SyncMutex::new(RunLogRedactor::new(
            SecretRedactor::default(),
            false,
        )));
        let profile: IdentityProfile = serde_json::from_value(serde_json::json!({
            "id": "test",
            "display_name": "test",
            "agent_kind": "codex",
            "credential": {"kind":"api_key", "vault_secret_id":"synthetic", "model_alias":"fixture", "max_concurrent_runs":2},
            "egress": {"upstream_proxy_id":null,"fail_closed":true},
            "locale_policy": {"timezone":null,"lang":null},
            "state":"active"
        })).unwrap();
        state
            .runs()
            .upsert(&RunRecord {
                run_id: RUN.into(),
                session_id: Some(SESSION.into()),
                profile_id: profile.id.clone(),
                agent_kind: profile.agent_kind.clone(),
                program: "/usr/bin/true".into(),
                args: vec![],
                status: TaskStatus::Running,
                exit_code: None,
                proxy_port: None,
                cleanup_verified: false,
                token_refreshed: false,
                snapshot_version: None,
                reason: None,
                created_at_ms: now_ms(),
                updated_at_ms: now_ms(),
            })
            .unwrap();
        state.active_runs.lock().await.insert(
            RUN.into(),
            crate::state::ActiveRunControl {
                cancel_in_progress: false,
                cancel_tx: watch::channel(None).0,
                egress_handle: Arc::new(Mutex::new(None)),
                done_notify: Arc::new(tokio::sync::Notify::new()),
                terminal: watch::channel(None).0,
                workspace_dir: root.clone(),
            },
        );
        publish(
            &state,
            RUN,
            SESSION,
            None,
            Endpoint::Socket(portal),
            PortalCredentials {
                redactor: redactor.clone(),
                home: root.clone(),
                projection: projection.map(str::to_owned),
            },
            &profile,
        )
        .await;
        state.active_runs.lock().await.remove(RUN);
        Self {
            root,
            socket,
            state,
            mock,
            redactor,
        }
    }

    async fn grant(&self, mode: GrantMode, uses: u32, keys: &[&str]) -> Grant {
        create(
            &self.state,
            GrantCreateRequest {
                session_id: SESSION.into(),
                portal: PortalKind::UrlOpen,
                mode,
                scope: GrantScope::UrlOpen {
                    host: "example.com".into(),
                    path_prefix: "/allowed".into(),
                    query: UrlQueryPolicy {
                        allowed_keys: keys.iter().map(|key| (*key).into()).collect(),
                        pinned: vec![],
                        allow_fragment: false,
                    },
                },
                expires_at_ms: Some(now_ms() + 60_000),
                uses_left: Some(uses),
            },
        )
        .await
        .unwrap()
    }

    async fn wait_pending(&self) -> PortalPendingView {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(view) = pending(&self.state, PortalPendingRequest { session_id: None })
                    .await
                    .requests
                    .pop()
                {
                    return view;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("expected a pending portal request")
    }

    async fn reset_frequency(&self) {
        self.state
            .portals
            .gate
            .lock()
            .await
            .get_mut(SESSION)
            .unwrap()
            .attempts
            .clear();
    }

    async fn arm_cancel(&self) {
        let (cancel_tx, mut cancel) = watch::channel(None);
        let done_notify = Arc::new(tokio::sync::Notify::new());
        self.state.active_runs.lock().await.insert(
            RUN.into(),
            crate::state::ActiveRunControl {
                cancel_in_progress: false,
                cancel_tx,
                egress_handle: Arc::new(Mutex::new(None)),
                done_notify: done_notify.clone(),
                terminal: watch::channel(None).0,
                workspace_dir: self.root.clone(),
            },
        );
        let state = self.state.clone();
        tokio::spawn(async move {
            cancel.changed().await.unwrap();
            state.active_runs.lock().await.remove(RUN);
            done_notify.notify_one();
        });
    }

    async fn cleanup(self) {
        close(&self.state, None, PortalDecidedBy::ControlPlane).await;
        drop(self.state);
        std::fs::remove_dir_all(self.root).unwrap();
    }
}

fn request(url: &str, reason: Option<&str>) -> PortalInvokeRequest {
    PortalInvokeRequest {
        action: PortalAction::UrlOpen { url: url.into() },
        reason: reason.map(str::to_owned),
    }
}

#[tokio::test]
async fn revoke_keeps_connection_open_and_respects_grant_priority() {
    let f = Fixture::new(None, false).await;
    let _ask = f.grant(GrantMode::Ask, 0, &[]).await;
    let allow = f.grant(GrantMode::Allow, 2, &[]).await;
    let deny = f.grant(GrantMode::Deny, 0, &[]).await;
    let mut stream = BufReader::new(UnixStream::connect(&f.socket).await.unwrap());
    async fn call(
        stream: &mut BufReader<UnixStream>,
        params: serde_json::Value,
    ) -> JsonRpcResponse {
        let frame = serde_json::json!({
            "jsonrpc":"2.0", "id":1, "method":"portals.invoke", "params":params,
        });
        stream
            .get_mut()
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }
    let input = serde_json::to_value(request("https://example.com/allowed/path", None)).unwrap();
    let mut spoof = input.clone();
    spoof["action"]["params"]["session_id"] = serde_json::json!("foreign");
    assert_eq!(call(&mut stream, spoof).await.error.unwrap().code, -32602);
    assert_eq!(
        call(&mut stream, input.clone()).await.error.unwrap().code,
        -32014
    );
    revoke(
        &f.state,
        GrantRevokeRequest {
            grant_id: deny.grant_id,
        },
    )
    .await
    .unwrap();
    assert!(call(&mut stream, input.clone()).await.error.is_none());
    f.reset_frequency().await;
    revoke(
        &f.state,
        GrantRevokeRequest {
            grant_id: allow.grant_id,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        call(&mut stream, input.clone()).await.error.unwrap().code,
        -32015
    );
    f.grant(GrantMode::Allow, 1, &[]).await;
    assert!(call(&mut stream, input).await.error.is_none());
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 2);
    let events = f.state.leases().query_events_after(0).unwrap();
    assert!(events.iter().any(|event| event.session_id.as_deref() == Some(SESSION)
        && matches!(&event.payload, TaskEventPayload::PolicyDenied { category, .. } if category == "portal_spoofed_identity")));
    f.cleanup().await;
}

#[tokio::test(start_paused = true)]
async fn ask_queue_coalesces_limits_and_times_out_independently() {
    let f = Fixture::new(None, true).await;
    let begin = |url: &'static str| {
        let state = f.state.clone();
        tokio::spawn(async move { invoke(&state, SESSION, request(url, None)).await })
    };
    let first = begin("https://example.com/first");
    let view = f.wait_pending().await;
    let same = begin("https://example.com/first");
    let other = begin("https://example.com/other");
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
    let views = pending(&f.state, PortalPendingRequest { session_id: None })
        .await
        .requests;
    assert_eq!(views.len(), 2);
    tokio::time::advance(Duration::from_secs(10)).await;
    let reject = invoke(
        &f.state,
        SESSION,
        request("https://example.com/limited", None),
    )
    .await
    .unwrap_err();
    assert_eq!(reject.0, -32014);
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
    tokio::time::advance(ASK_TIMEOUT - Duration::from_secs(11)).await;
    let approval = tokio::spawn({
        let state = f.state.clone();
        let request_id = view.request_id.clone();
        async move {
            decide(
                &state,
                PortalDecideRequest {
                    request_id,
                    decision: PortalApproval::AllowOnce,
                },
            )
            .await
        }
    });
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!first.is_finished());
    assert!(matches!(
        other.await.unwrap().unwrap().outcome,
        PortalOutcome::Timeout
    ));
    assert_eq!(
        decide(
            &f.state,
            PortalDecideRequest {
                request_id: view.request_id.clone(),
                decision: PortalApproval::Deny
            }
        )
        .await
        .unwrap_err()
        .0,
        -32004
    );
    tokio::time::advance(OPENER_TIMEOUT).await;
    assert!(!approval.await.unwrap().unwrap().opened);
    for call in [first, same] {
        let value = call.await.unwrap().unwrap();
        assert_eq!(value.request_id, view.request_id);
        assert!(matches!(value.outcome, PortalOutcome::Timeout));
    }
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 1);
    f.cleanup().await;
}

#[tokio::test]
async fn panic_opener_uses_the_last_latch_read() {
    for ordering in ["before_gate", "after_commit", "after_check", "after_spawn"] {
        let f = Fixture::new(None, false).await;
        f.grant(GrantMode::Allow, 1, &[]).await;
        let reached = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        {
            let mut hooks = f.state.portals.hooks.lock().unwrap();
            let hook = Some((reached.clone(), release.clone()));
            match ordering {
                "after_commit" => hooks.after_commit = hook,
                "after_check" => hooks.after_check = hook,
                "after_spawn" => hooks.after_spawn = hook,
                _ => {}
            }
        }
        let before_gate = ordering == "before_gate";
        let mut gate = if before_gate {
            Some(f.state.portals.gate.lock().await)
        } else {
            None
        };
        let attempt = || {
            let state = f.state.clone();
            tokio::spawn(async move {
                invoke(
                    &state,
                    SESSION,
                    request("https://example.com/allowed", None),
                )
                .await
            })
        };
        let mut task = None;
        let start = std::time::Instant::now();
        if !before_gate {
            task = Some(attempt());
            reached.wait().await;
        }
        let panic_started = std::time::Instant::now();
        let panic_task = tokio::spawn({
            let state = f.state.clone();
            async move { crate::panic_control::panic(&state, None).await.unwrap() }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while !f.state.panic_latched.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let latch_elapsed = panic_started.elapsed();
        if before_gate {
            task = Some(attempt());
            drop(gate.take());
        } else {
            release.wait().await;
        }
        drop(gate);
        let decision = task.unwrap().await.unwrap();
        let opened = matches!(ordering, "after_check" | "after_spawn");
        assert_eq!(decision.is_ok(), opened);
        assert_eq!(f.mock.count.load(Ordering::SeqCst), u32::from(opened));
        if !before_gate {
            assert!(f.state.leases().query_events_after(0).unwrap().iter().any(|event|
                matches!(&event.payload, TaskEventPayload::PortalDecided { opened: actual, decided_by, .. }
                    if *actual == opened && (opened || matches!(decided_by, PortalDecidedBy::Panic)))));
        }
        let panic = panic_task.await.unwrap();
        assert_eq!(panic.revoked_grants, 1);
        println!(
            "opener_interleaving={ordering} latch_us={} total_us={}",
            latch_elapsed.as_micros(),
            start.elapsed().as_micros()
        );
        f.cleanup().await;
    }
}

#[tokio::test]
async fn shutdown_unlinks_and_closes_idle_and_pending_connections() {
    let f = Fixture::new(None, false).await;
    f.grant(GrantMode::Allow, 1, &[]).await;
    let mut idle = BufReader::new(UnixStream::connect(&f.socket).await.unwrap());
    let mut busy = BufReader::new(UnixStream::connect(&f.socket).await.unwrap());
    busy.get_mut().write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"portals.invoke\",\"params\":{\"action\":{\"portal\":\"url.open\",\"params\":{\"url\":\"https://example.org/\"}}}}\n").await.unwrap();
    f.wait_pending().await;
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        crate::panic_control::panic(&f.state, None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.revoked_grants, 1);
    assert_eq!(result.closed_portal_connections, 2);
    assert!(!f.socket.exists());
    assert!(UnixStream::connect(&f.socket).await.is_err());
    for stream in [&mut idle, &mut busy] {
        let mut buffer = String::new();
        tokio::time::timeout(Duration::from_secs(1), async {
            while stream.read_line(&mut buffer).await.unwrap() != 0 {
                buffer.clear();
            }
        })
        .await
        .unwrap();
    }
    println!(
        "portal_shutdown_eof_unlink_us={}",
        started.elapsed().as_micros()
    );
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
    assert!(f
        .state
        .leases()
        .query_events_after(0)
        .unwrap()
        .iter()
        .any(|event| matches!(
            event.payload,
            TaskEventPayload::PortalDecided {
                decision: PortalDecision::Denied,
                decided_by: PortalDecidedBy::Panic,
                opened: false,
                ..
            }
        )));
    f.cleanup().await;
}

fn scan(value: &[u8], needles: &[Vec<u8>]) {
    assert!(
        !needles
            .iter()
            .any(|needle| value.windows(needle.len()).any(|window| window == needle)),
        "synthetic secret found in portal audit artifact"
    );
}

fn encoded(secret: &str) -> String {
    secret
        .as_bytes()
        .iter()
        .map(|byte| format!("%{byte:02X}"))
        .collect()
}

#[derive(Clone, Default)]
struct Trace(Arc<SyncMutex<Vec<u8>>>);

impl Write for Trace {
    fn write(&mut self, value: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(value);
        Ok(value.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn projected_and_proxy_credentials_and_high_entropy_never_reach_audit() {
    let trace = Trace::default();
    let trace_capture = trace.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || trace_capture.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let f = Fixture::new(Some("projected.json"), false).await;
    let wal =
        atomium_core::sqlite_security::SecureSqliteConnection::open(f.root.join("s.db")).unwrap();
    wal.execute_batch("BEGIN; SELECT * FROM task_events;")
        .unwrap();
    let mut pushed = f.state.subscribe_live_events();
    let canary = |n| EncryptedVault::digest_hex(uuid::Uuid::now_v7().as_bytes())[..n].to_owned();
    let short = [canary(8), canary(15)];
    let projected = [canary(16), canary(28)];
    use base64::Engine as _;
    let random = uuid::Uuid::now_v7();
    let more = uuid::Uuid::now_v7();
    let bytes = [random.as_bytes().as_slice(), more.as_bytes().as_slice()].concat();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let noisy = [
        canary(28),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes[..24]),
        bytes
            .iter()
            .map(|byte| alphabet[usize::from(*byte) % alphabet.len()] as char)
            .collect::<String>(),
    ];
    for value in &short {
        f.state
            .portals
            .upstream_credentials
            .lock()
            .unwrap()
            .add_known_credential(value.as_bytes());
    }
    for (token, projected_material) in projected
        .iter()
        .map(|v| (v, true))
        .chain(short.iter().map(|v| (v, false)))
    {
        if projected_material {
            let bytes = serde_json::to_vec(&serde_json::json!({"access_token":token})).unwrap();
            f.state.vault().write_blob("portal-canary", &bytes).unwrap();
            let material = f.state.vault().read_blob("portal-canary").unwrap();
            atomium_core::project_isolated_oauth_file(&f.root, "projected.json", &material)
                .unwrap();
        }
        for value in [token.clone(), encoded(token)] {
            for url in [
                format!("https://example.com/?q={value}"),
                format!("https://example.com/{value}"),
                format!("https://example.com/#{value}"),
            ] {
                let error = invoke(&f.state, SESSION, request(&url, None))
                    .await
                    .unwrap_err();
                assert_eq!(error.0, -32014);
                assert_eq!(error.1, "credential_in_url");
            }
            let mut gate = f.state.portals.gate.lock().await;
            let session = gate.get_mut(SESSION).unwrap();
            session.attempts.clear();
            session.total = 0;
        }
    }
    assert!(pending(&f.state, PortalPendingRequest { session_id: None })
        .await
        .requests
        .is_empty());
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
    f.reset_frequency().await;
    f.grant(GrantMode::Allow, 1, &["state"]).await;
    let auto = format!(
        "https://example.com/allowed/prefix.{}?state={}",
        encoded(&noisy[0]),
        noisy[1]
    );
    assert!(matches!(
        invoke(&f.state, SESSION, request(&auto, Some(&noisy[2])))
            .await
            .unwrap()
            .outcome,
        PortalOutcome::Opened
    ));
    let ask = format!(
        "https://{}.example.com/{}/{}?client_id={}&{}=public#{}",
        noisy[0],
        noisy[1],
        encoded(&noisy[2]),
        noisy[1],
        noisy[2],
        noisy[0]
    );
    let decision = tokio::join!(
        invoke(&f.state, SESSION, request(&ask, Some(&encoded(&noisy[2])))),
        async {
            let view = f.wait_pending().await;
            let needles = noisy
                .iter()
                .flat_map(|value| [value.as_bytes().to_vec(), encoded(value).into_bytes()])
                .collect::<Vec<_>>();
            scan(&serde_json::to_vec(&view).unwrap(), &needles);
            decide(
                &f.state,
                PortalDecideRequest {
                    request_id: view.request_id,
                    decision: PortalApproval::Deny,
                },
            )
            .await
            .unwrap()
        },
    );
    assert!(!decision.1.opened);
    let permitted = tokio::join!(
        invoke(&f.state, SESSION, request(&ask, Some(&noisy[2]))),
        async {
            let view = f.wait_pending().await;
            decide(
                &f.state,
                PortalDecideRequest {
                    request_id: view.request_id,
                    decision: PortalApproval::AllowOnce,
                },
            )
            .await
            .unwrap()
        },
    );
    assert!(permitted.1.opened);
    f.reset_frequency().await;
    let bad = format!("https://@example.com/{}", noisy[1]);
    assert_eq!(
        invoke(&f.state, SESSION, request(&bad, None))
            .await
            .unwrap_err()
            .0,
        -32602
    );
    let needles = short
        .iter()
        .chain(&projected)
        .chain(&noisy)
        .flat_map(|value| [value.as_bytes().to_vec(), encoded(value).into_bytes()])
        .collect::<Vec<_>>();
    let live = std::iter::from_fn(|| pushed.try_recv().ok())
        .filter_map(|event| crate::transport::format_push_frame(&event))
        .collect::<String>();
    scan(live.as_bytes(), &needles);
    scan(
        &serde_json::to_vec(&f.state.runs().get(RUN).unwrap()).unwrap(),
        &needles,
    );
    for name in ["s.db", "s.db-wal"] {
        scan(&std::fs::read(f.root.join(name)).unwrap(), &needles);
    }
    {
        let trace = trace.0.lock().unwrap();
        let encoded_digest = EncryptedVault::digest_hex(encoded(&noisy[0]).as_bytes());
        let marker = format!(
            "example.com/allowed/prefix.<seg:sha256:{}>",
            &encoded_digest[..12]
        );
        assert!(trace
            .windows(marker.len())
            .any(|value| value == marker.as_bytes()));
        scan(&trace, &needles);
    }
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 2);
    assert!(!f.redactor.lock().unwrap().digest_only);
    drop(wal);
    f.cleanup().await;
}

#[tokio::test]
async fn deny_and_revoked_allow_match_encoded_scopes_and_extra_parameters() {
    for mode in [GrantMode::Deny, GrantMode::Allow] {
        let f = Fixture::new(None, false).await;
        let grant = f.grant(mode, 3, &[]).await;
        if mode == GrantMode::Allow {
            revoke(
                &f.state,
                GrantRevokeRequest {
                    grant_id: grant.grant_id,
                },
            )
            .await
            .unwrap();
        }
        for suffix in ["?extra=value", "#fragment", "/a%2fb"] {
            f.reset_frequency().await;
            let err = invoke(
                &f.state,
                SESSION,
                request(&format!("https://example.com/allowed{suffix}"), None),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err.0,
                if mode == GrantMode::Deny {
                    -32014
                } else {
                    -32015
                }
            );
        }
        assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
        assert!(pending(&f.state, PortalPendingRequest { session_id: None })
            .await
            .requests
            .is_empty());
        f.cleanup().await;
    }
}

#[tokio::test(start_paused = true)]
async fn lifetime_twenty_attempt_limit_survives_bucket_refills() {
    let f = Fixture::new(None, false).await;
    f.grant(GrantMode::Deny, 1, &[]).await;
    for _ in 0..20 {
        tokio::time::advance(Duration::from_secs(10)).await;
        let err = invoke(
            &f.state,
            SESSION,
            request("https://example.com/allowed", None),
        )
        .await
        .unwrap_err();
        assert_eq!(err.2.unwrap()["kind"], "policy_denied");
    }
    tokio::time::advance(Duration::from_secs(10)).await;
    let err = invoke(
        &f.state,
        SESSION,
        request("https://example.com/allowed", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.2.unwrap()["kind"], "rate_limited");
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
    f.cleanup().await;
}

#[tokio::test]
async fn credential_guard_missing_symlink_and_digest_only_fail_closed() {
    for source in ["missing", "symlink", "digest_only"] {
        let f = Fixture::new(Some("projected.json"), false).await;
        if source == "symlink" {
            std::os::unix::fs::symlink(f.root.join("s.db"), f.root.join("projected.json")).unwrap();
        }
        if source == "digest_only" {
            f.redactor.lock().unwrap().digest_only = true;
        }
        let err = invoke(
            &f.state,
            SESSION,
            request("https://example.com/allowed", None),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, -32014);
        assert_eq!(err.2.unwrap()["kind"], "policy_denied");
        assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
        assert!(pending(&f.state, PortalPendingRequest { session_id: None })
            .await
            .requests
            .is_empty());
        assert!(!f
            .state
            .leases()
            .query_events_after(0)
            .unwrap()
            .iter()
            .any(|event| matches!(event.payload, TaskEventPayload::PortalRequested { .. })));
        f.cleanup().await;
    }
}

#[tokio::test]
async fn duplicate_public_query_preview_retains_both_values() {
    let f = Fixture::new(None, false).await;
    let call = tokio::spawn({
        let state = f.state.clone();
        async move {
            invoke(
                &state,
                SESSION,
                request(
                    "https://example.com/?redirect_uri=bad&redirect_uri=good",
                    None,
                ),
            )
            .await
        }
    });
    let view = f.wait_pending().await;
    assert_eq!(view.query_preview["redirect_uri"], "[duplicate] bad | good");
    close(&f.state, None, PortalDecidedBy::ControlPlane).await;
    call.await.unwrap().unwrap();
    f.cleanup().await;
}

async fn cancel_run(state: &Arc<DaemonState>, run_id: &str) {
    crate::session_engine::handle_runs_cancel(
        state,
        RunCancelRequest {
            run_id: run_id.into(),
            reason: None,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn revocation_and_cancel_serialize_with_auto_and_once_openers() {
    for once in [false, true] {
        for closing in [false, true] {
            for first in [false, true] {
                let f = Fixture::new(None, false).await;
                let grant = f
                    .grant(
                        if once {
                            GrantMode::Ask
                        } else {
                            GrantMode::Allow
                        },
                        2,
                        &[],
                    )
                    .await;
                let start = || {
                    let state = f.state.clone();
                    tokio::spawn(async move {
                        invoke(
                            &state,
                            SESSION,
                            request("https://example.com/allowed", None),
                        )
                        .await
                    })
                };
                let pending_call = if once { Some(start()) } else { None };
                let view = if once {
                    Some(f.wait_pending().await)
                } else {
                    None
                };
                if closing {
                    f.arm_cancel().await;
                }
                if first {
                    if closing {
                        cancel_run(&f.state, RUN).await;
                    } else {
                        revoke(
                            &f.state,
                            GrantRevokeRequest {
                                grant_id: grant.grant_id.clone(),
                            },
                        )
                        .await
                        .unwrap();
                    }
                }
                let reached = Arc::new(Barrier::new(2));
                let release = Arc::new(Barrier::new(2));
                if !first {
                    f.state.portals.hooks.lock().unwrap().after_spawn =
                        Some((reached.clone(), release.clone()));
                }
                let opener = if let Some(view) = view {
                    let state = f.state.clone();
                    tokio::spawn(async move {
                        decide(
                            &state,
                            PortalDecideRequest {
                                request_id: view.request_id,
                                decision: PortalApproval::AllowOnce,
                            },
                        )
                        .await
                        .map(|_| ())
                    })
                } else {
                    let task = start();
                    tokio::spawn(async move { task.await.unwrap().map(|_| ()) })
                };
                if !first {
                    reached.wait().await;
                    let mutation = tokio::spawn({
                        let state = f.state.clone();
                        let id = grant.grant_id.clone();
                        async move {
                            if closing {
                                cancel_run(&state, RUN).await;
                            } else {
                                revoke(&state, GrantRevokeRequest { grant_id: id })
                                    .await
                                    .unwrap();
                            }
                        }
                    });
                    tokio::task::yield_now().await;
                    assert!(!mutation.is_finished());
                    release.wait().await;
                    mutation.await.unwrap();
                }
                let result = opener.await.unwrap();
                let allowed = !first || (once && !closing);
                assert_eq!(result.is_ok(), allowed);
                assert_eq!(f.mock.count.load(Ordering::SeqCst), u32::from(allowed));
                if let Some(call) = pending_call {
                    call.await.unwrap().ok();
                }
                f.cleanup().await;
            }
        }
    }
}

#[tokio::test]
async fn panic_allow_once_respects_the_last_latch_read() {
    for opened in [false, true] {
        let f = Fixture::new(None, false).await;
        let call = tokio::spawn({
            let state = f.state.clone();
            async move {
                invoke(
                    &state,
                    SESSION,
                    request("https://example.com/allowed", None),
                )
                .await
            }
        });
        let view = f.wait_pending().await;
        let reached = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        {
            let mut hooks = f.state.portals.hooks.lock().unwrap();
            let slot = if opened {
                &mut hooks.after_check
            } else {
                &mut hooks.after_commit
            };
            *slot = Some((reached.clone(), release.clone()));
        }
        let approval = tokio::spawn({
            let state = f.state.clone();
            async move {
                decide(
                    &state,
                    PortalDecideRequest {
                        request_id: view.request_id,
                        decision: PortalApproval::AllowOnce,
                    },
                )
                .await
            }
        });
        reached.wait().await;
        let panic = tokio::spawn({
            let state = f.state.clone();
            async move { crate::panic_control::panic(&state, None).await }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while !f.state.panic_latched.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        release.wait().await;
        let approval = approval.await.unwrap();
        let outcome = call.await.unwrap();
        if opened {
            assert!(approval.unwrap().opened);
            assert!(matches!(outcome.unwrap().outcome, PortalOutcome::Opened));
        } else {
            assert_eq!(approval.unwrap_err().0, -32002);
            assert_eq!(outcome.unwrap_err().0, -32002);
        }
        panic.await.unwrap().unwrap();
        assert_eq!(f.mock.count.load(Ordering::SeqCst), u32::from(opened));
        assert!(f
            .state
            .leases()
            .query_events_after(0)
            .unwrap()
            .iter()
            .any(|event| {
                matches!(&event.payload, TaskEventPayload::PortalDecided {
            opened: actual, decided_by, ..
        } if *actual == opened && (opened || matches!(decided_by, PortalDecidedBy::Panic)))
            }));
        f.cleanup().await;
    }
}

#[tokio::test]
async fn opener_spec_contains_exact_expected_canonical_url() {
    let url = ValidUrl::parse("https://EXAMPLE.COM:443/allowed?client_id=public").unwrap();
    let opener = Mock {
        count: AtomicU32::new(0),
        wait: false,
        expected_url: Some("https://example.com/allowed?client_id=public"),
    };
    let command = OpenerCommand::new(&url).unwrap();
    assert!(opener
        .spawn(command)
        .unwrap()
        .wait()
        .await
        .unwrap()
        .success());
    assert_eq!(opener.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn runs_cancel_closes_portal_connections_and_audits_pending_denial() {
    let f = Fixture::new(None, false).await;
    f.arm_cancel().await;
    let mut idle = BufReader::new(UnixStream::connect(&f.socket).await.unwrap());
    let mut busy = BufReader::new(UnixStream::connect(&f.socket).await.unwrap());
    busy.get_mut().write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"portals.invoke\",\"params\":{\"action\":{\"portal\":\"url.open\",\"params\":{\"url\":\"https://example.org/\"}}}}\n").await.unwrap();
    let view = f.wait_pending().await;
    tokio::time::timeout(Duration::from_secs(1), async {
        cancel_run(&f.state, RUN).await;
        for stream in [&mut idle, &mut busy] {
            let mut line = String::new();
            while stream.read_line(&mut line).await.unwrap() != 0 {
                line.clear();
            }
        }
    })
    .await
    .unwrap();
    assert!(!f.socket.exists());
    assert!(UnixStream::connect(&f.socket).await.is_err());
    assert!(f.state.leases().query_events_after(0).unwrap().iter().any(|event| {
        matches!(&event.payload, TaskEventPayload::PortalDecided {
            request_id, decision: PortalDecision::Denied, decided_by: PortalDecidedBy::ControlPlane, opened: false,
        } if request_id == &view.request_id)
    }));
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
    f.cleanup().await;
}

#[tokio::test]
async fn pending_is_lost_on_restart_and_incomplete_run_grants_are_revoked() {
    let f = Fixture::new(None, false).await;
    f.grant(GrantMode::Allow, 1, &[]).await;
    let call = tokio::spawn({
        let state = f.state.clone();
        async move { invoke(&state, SESSION, request("https://example.org/", None)).await }
    });
    let view = f.wait_pending().await;
    // Drop in-memory state without a graceful close transaction.
    let Session { listener, .. } = f.state.portals.gate.lock().await.remove(SESSION).unwrap();
    listener.expect("L1 socket listener").shutdown().await;
    call.abort();
    let _ = call.await;

    let reopened = DaemonState::open(&f.root.join("s.db")).unwrap();
    assert!(
        pending(&reopened, PortalPendingRequest { session_id: None })
            .await
            .requests
            .is_empty()
    );
    assert_eq!(
        decide(
            &reopened,
            PortalDecideRequest {
                request_id: view.request_id,
                decision: PortalApproval::AllowOnce,
            }
        )
        .await
        .unwrap_err()
        .0,
        -32004
    );
    let grants = reopened.runs().portal_grants(Some(SESSION)).unwrap();
    assert_eq!(grants.len(), 1);
    assert!(grants[0].revoked_at_ms.is_some());
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
    drop(reopened);
    f.cleanup().await;
}

#[tokio::test]
async fn host_keychain_slot_run_denies_url_open_with_reason_only_audit() {
    let root = std::env::temp_dir().join(format!(
        "pt-{}",
        &uuid::Uuid::now_v7().simple().to_string()[20..]
    ));
    let mut state = DaemonState::open(&root.join("s.db"))
        .unwrap()
        .with_unsandboxed_dev_mode(true);
    let mock = Arc::new(Mock {
        count: AtomicU32::new(0),
        wait: false,
        expected_url: None,
    });
    let executable = root.join("atomium-portal");
    std::fs::copy("/usr/bin/true", &executable).unwrap();
    state.portals.shim = Some(Shim::install(&state.runs_dir, &executable).unwrap());
    state.portals.opener = Some(mock.clone());
    let canary = uuid::Uuid::now_v7().simple().to_string();
    let material = serde_json::to_vec(&serde_json::json!({
        "id_token_email": "fixture@example.test",
        "token": { "access_token": canary },
    }))
    .unwrap();
    state
        .vault()
        .write_blob("fixture-oauth", &material)
        .unwrap();
    let profile: IdentityProfile = serde_json::from_value(serde_json::json!({
        "id": "test-host-slot", "display_name": "test", "agent_kind": "agy",
        "credential": { "kind": "oauth_snapshot", "vault_blob_id": "fixture-oauth",
            "snapshot_version": 1, "content_digest": EncryptedVault::digest_hex(&material),
            "mode": { "storage": "host_keychain_slot", "service": "fixture-service", "account": "fixture-account" } },
        "egress": { "upstream_proxy_id": null, "fail_closed": true },
        "locale_policy": { "timezone": null, "lang": null }, "state": "active"
    })).unwrap();
    state.profiles().upsert(&profile).unwrap();
    let state = Arc::new(state);
    let run = crate::session_engine::handle_runs_start(
        &state,
        serde_json::from_value(serde_json::json!({
            "profile_id": profile.id, "program": "/bin/sleep", "args": ["60"]
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let session_id = run.session_id.as_deref().unwrap();
    let result = invoke(
        &state,
        session_id,
        request("https://example.org/projection-guard", None),
    )
    .await
    .unwrap_err();
    assert_eq!(result.0, -32014);
    assert_eq!(result.2.unwrap()["kind"], "policy_denied");
    assert!(pending(&state, PortalPendingRequest { session_id: None })
        .await
        .requests
        .is_empty());
    let events = state.leases().query_events_after(0).unwrap();
    let audit = events
        .iter()
        .filter(|event| {
            matches!(
                event.payload,
                TaskEventPayload::PolicyDenied { .. }
                    | TaskEventPayload::PortalRequested { .. }
                    | TaskEventPayload::PortalDecided { .. }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(audit.len(), 1);
    assert!(
        matches!(&audit[0].payload, TaskEventPayload::PolicyDenied { category, detail }
        if category == "portal_credential_guard_unavailable" && detail == "policy_denied")
    );
    assert_eq!(mock.count.load(Ordering::SeqCst), 0);
    cancel_run(&state, &run.run_id).await;
    drop(state);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn revoking_ask_or_lone_deny_falls_back_to_ungranted_ask() {
    for mode in [GrantMode::Ask, GrantMode::Deny] {
        let f = Fixture::new(None, false).await;
        let grant = f.grant(mode, 1, &[]).await;
        revoke(
            &f.state,
            GrantRevokeRequest {
                grant_id: grant.grant_id,
            },
        )
        .await
        .unwrap();
        let call = tokio::spawn({
            let state = f.state.clone();
            async move {
                invoke(
                    &state,
                    SESSION,
                    request("https://example.com/allowed", None),
                )
                .await
            }
        });
        let view = f.wait_pending().await;
        assert!(f.state.leases().query_events_after(0).unwrap().iter().any(|event| {
            matches!(&event.payload, TaskEventPayload::PortalRequested { request_id, route: PortalRoute::Ask, grant_id: None, .. }
                if request_id == &view.request_id)
        }));
        decide(
            &f.state,
            PortalDecideRequest {
                request_id: view.request_id,
                decision: PortalApproval::Deny,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            call.await.unwrap().unwrap().outcome,
            PortalOutcome::Denied
        ));
        assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
        f.cleanup().await;
    }
}

#[tokio::test(start_paused = true)]
async fn grants_self_rate_limit_is_isolated_from_url_open_quota() {
    let f = Fixture::new(None, false).await;
    f.grant(GrantMode::Allow, 1, &[]).await;
    for _ in 0..20 {
        let listed = grants_self(&f.state, SESSION).await.unwrap();
        assert_eq!(listed.grants.len(), 1);
    }
    let err = grants_self(&f.state, SESSION).await.unwrap_err();
    assert_eq!(err.0, -32014);
    assert_eq!(err.2.unwrap()["kind"], "rate_limited");
    // The child exits on the OS clock. Prevent Tokio from advancing its timeout while waiting.
    tokio::time::resume();
    let opened = invoke(
        &f.state,
        SESSION,
        request("https://example.com/allowed", None),
    )
    .await
    .unwrap();
    assert!(matches!(opened.outcome, PortalOutcome::Opened));
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 1);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(grants_self(&f.state, SESSION).await.is_ok());
    f.cleanup().await;
}

#[tokio::test]
async fn closure_stale_allow_becomes_ask_without_consumption() {
    for expire in [true, false] {
        let f = Fixture::new(None, false).await;
        let mut grant = f.grant(GrantMode::Allow, 1, &[]).await;
        let selected = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        f.state.portals.hooks.lock().unwrap().before_consume =
            Some((selected.clone(), resume.clone()));
        let state = f.state.clone();
        let task = tokio::spawn(async move {
            invoke(
                &state,
                SESSION,
                request("https://example.com/allowed", None),
            )
            .await
        });
        selected.wait().await;
        if expire {
            grant.expires_at_ms = Some(now_ms() + 10);
        } else {
            grant.uses_left = Some(0);
        }
        f.state
            .runs()
            .write_portal_grants(Some(RUN), std::slice::from_ref(&grant))
            .unwrap();
        if expire {
            while now_ms() < grant.expires_at_ms.unwrap() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        resume.wait().await;
        let pending = f.wait_pending().await;
        assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
        let stored = f
            .state
            .runs()
            .portal_grants(Some(SESSION))
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(stored.uses_left, grant.uses_left);
        assert_eq!(stored.expires_at_ms, grant.expires_at_ms);
        decide(
            &f.state,
            PortalDecideRequest {
                request_id: pending.request_id,
                decision: PortalApproval::Deny,
            },
        )
        .await
        .unwrap();
        assert!(!matches!(
            task.await.unwrap().unwrap().outcome,
            PortalOutcome::Opened
        ));
        f.cleanup().await;
    }
}

#[test]
fn closure_fragment_asks_even_with_explicit_legacy_permission() {
    let grant: Grant = serde_json::from_value(serde_json::json!({
        "grant_id":"legacy","session_id":SESSION,"portal":"url.open","mode":"allow",
        "origin":{"type":"user"},"uses_left":1,"expires_at_ms":now_ms()+60_000,
        "requires_presence":false,"created_at_ms":now_ms(),"revoked_at_ms":null,
        "scope":{"portal":"url.open","host":"example.com","path_prefix":"/",
            "query":{"allowed_keys":[],"pinned":[],"allow_fragment":true}}
    }))
    .unwrap();
    let grants = [grant];
    assert!(matches!(
        route(
            &grants,
            &ValidUrl::parse("https://example.com/").unwrap(),
            now_ms()
        ),
        Route::Allow(_)
    ));
    for url in ["https://example.com/#", "https://example.com/#section"] {
        assert!(matches!(
            route(&grants, &ValidUrl::parse(url).unwrap(), now_ms()),
            Route::Ask
        ));
    }
}

#[tokio::test]
async fn closure_grant_scope_credentials_rejected_at_control_rpc() {
    use atomium_core::sqlite_security::SecureSqliteConnection;
    let trace = Trace::default();
    let writer = trace.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _capture = tracing::subscriber::set_default(subscriber);
    let f = Fixture::new(Some("projection.json"), false).await;
    let db = SecureSqliteConnection::open(f.root.join("s.db")).unwrap();
    // Keep the WAL observable and trap even an attempted insert during the red run.
    db.execute_batch(
        "CREATE TRIGGER refuse_grant BEFORE INSERT ON portal_grants
                      BEGIN SELECT RAISE(ABORT, 'unexpected insert'); END;
                      BEGIN; SELECT * FROM portal_grants;",
    )
    .unwrap();
    let (client, server) = UnixStream::pair().unwrap();
    let transport = tokio::spawn(crate::transport::handle_connection(server, f.state.clone()));
    let mut client = BufReader::new(client);
    let mut pushed = f.state.subscribe_live_events();
    let mut needles = Vec::new();
    let mut requests = 0;
    for length in [8, 15, 16, 28] {
        let token =
            EncryptedVault::digest_hex(uuid::Uuid::now_v7().as_bytes())[..length].to_owned();
        if length < 16 {
            f.state
                .portals
                .upstream_credentials
                .lock()
                .unwrap()
                .add_known_credential(token.as_bytes());
        }
        let projection = serde_json::json!({"access_token": if length >= 16 { token.as_str() } else { "public-fixture-value" }});
        atomium_core::project_isolated_oauth_file(
            &f.root,
            "projection.json",
            &serde_json::to_vec(&projection).unwrap(),
        )
        .unwrap();
        for value in [&token, &encoded(&token)] {
            needles.push(value.as_bytes().to_vec());
            for field in ["host", "path_prefix", "allowed_key", "pin_key", "pin_value"] {
                let mut scope = serde_json::json!({"portal":"url.open","host":"example.com","path_prefix":"/",
                    "query":{"allowed_keys":["client_id"],"pinned":[{"key":"client_id","value":"public"}],"allow_fragment":false}});
                match field {
                    "host" => scope["host"] = format!("{value}.example.com").into(),
                    "path_prefix" => scope["path_prefix"] = format!("/{value}").into(),
                    "allowed_key" => scope["query"]["allowed_keys"][0] = value.clone().into(),
                    "pin_key" => scope["query"]["pinned"][0]["key"] = value.clone().into(),
                    "pin_value" => scope["query"]["pinned"][0]["value"] = value.clone().into(),
                    _ => unreachable!(),
                }
                let req = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"grants.create",
                    "params":{"session_id":SESSION,"portal":"url.open","mode":"allow","scope":scope,
                              "uses_left":1,"expires_at_ms":now_ms()+60_000}});
                client
                    .write_all(format!("{req}\n").as_bytes())
                    .await
                    .unwrap();
                let mut line = String::new();
                client.read_line(&mut line).await.unwrap();
                scan(line.as_bytes(), &needles);
                let response: JsonRpcResponse = serde_json::from_str(&line).unwrap();
                let err = response.error.expect("scope must be rejected");
                assert_eq!(err.code, -32014);
                assert!(err.message == "credential_in_grant");
                assert!(err.data == Some(serde_json::json!({"kind":"credential_in_grant"})));
                requests += 1;
            }
        }
    }
    drop(client);
    transport.await.unwrap().unwrap();
    assert!(f
        .state
        .runs()
        .portal_grants(Some(SESSION))
        .unwrap()
        .is_empty());
    for _ in 0..requests {
        let event = pushed.try_recv().unwrap();
        scan(
            crate::transport::format_push_frame(&event)
                .unwrap()
                .as_bytes(),
            &needles,
        );
        assert!(
            matches!(event.payload, TaskEventPayload::PolicyDenied { category, detail }
            if category == "portal_credential_in_grant" && detail == "credential_in_grant")
        );
    }
    assert!(matches!(
        pushed.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    tracing::info!("grant scope capture complete");
    assert!(!trace.0.lock().unwrap().is_empty());
    scan(&trace.0.lock().unwrap(), &needles);
    for name in ["s.db", "s.db-wal"] {
        scan(&std::fs::read(f.root.join(name)).unwrap(), &needles);
    }
    drop(db);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opener_and_probes_during_descriptor_handoff() {
    let fixture = Fixture::new(None, false).await;
    let traffic = crate::l3_tests::RightsTraffic::start();
    fixture.grant(GrantMode::Allow, 3, &[]).await;
    for _ in 0..3 {
        let reply = invoke(
            &fixture.state,
            SESSION,
            request("https://example.com/allowed", None),
        )
        .await
        .unwrap();
        assert!(matches!(reply.outcome, PortalOutcome::Opened));
        #[cfg(target_os = "macos")]
        atomium_runtime::probes::preflight_policy("(version 1)(allow default)")
            .await
            .unwrap();
    }
    drop(traffic);
    fixture.cleanup().await;
}
