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
}

impl Opener for Mock {
    fn spawn(&self, spec: OpenerCommand) -> std::io::Result<Child> {
        assert_eq!(spec.program, "/usr/bin/open");
        assert_eq!(spec.args[0], "-u");
        assert!(spec.args[1].starts_with("https://"));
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
        publish(
            &state,
            RUN,
            SESSION,
            None,
            portal,
            PortalCredentials {
                redactor: redactor.clone(),
                home: root.clone(),
                projection: projection.map(str::to_owned),
            },
            &profile,
        )
        .await;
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
    let reject = invoke(
        &f.state,
        SESSION,
        request("https://example.com/limited", None),
    )
    .await
    .unwrap_err();
    assert_eq!(reject.0, -32014);
    assert_eq!(f.mock.count.load(Ordering::SeqCst), 0);
    tokio::time::advance(ASK_TIMEOUT - Duration::from_secs(1)).await;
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
    let noisy = [
        canary(28),
        format!("aB_{}", canary(25)),
        format!("AZ{}", canary(24)),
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
        "https://example.com/allowed/{}?state={}",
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
        let marker = format!("example.com/allowed/<seg:sha256:{}>", &encoded_digest[..12]);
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
