mod capture_source;
mod launchagent;

use anyhow::{anyhow, Result};
use atomium_core::ProfileStore;
use atomium_protocol::{
    ApprovalCreateRequest, ApprovalResolveRequest, CandidateFreezeRequest, JsonRpcRequest,
    JsonRpcResponse, OAuthStorageMode, RunCancelRequest, RunStartRequest,
    SubscriptionActivateRequest, SubscriptionCaptureRequest, TaskEvent, TaskEventPayload,
    TaskStatus, WorkspaceImportLimits, WorkspaceImportRequest,
};
use atomium_runtime::{MacOsSeatbeltBackend, RuntimeBackend};
use clap::{Parser, Subcommand, ValueEnum};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser)]
#[command(name = "atomium-cli", about = "Atomium thin CLI client")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, ValueEnum)]
enum StorageModeArg {
    IsolatedFile,
    HostKeychainSlot,
}

#[derive(Subcommand)]
enum Commands {
    /// Run M0 runtime boundary probes and emit capabilities/evidence JSON
    Doctor {
        #[arg(long)]
        emit_evidence: Option<PathBuf>,
    },
    /// Print quick runtime probe summary
    Probe {
        #[arg(long)]
        emit_evidence: Option<PathBuf>,
    },
    /// Check daemon socket connectivity
    Daemon {
        #[command(subcommand)]
        action: Option<DaemonCommands>,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },
    Grant {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: GrantCommands,
    },
    Portal {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: PortalCommands,
    },
    Capabilities {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    Privacy {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: PrivacyCommands,
    },
    /// Inspect stored identity profiles directly from SQLite
    Profile {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Manage AI subscriptions (credentials sealed in the encrypted Vault) via atomiumd
    Subscription {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: SubscriptionCommands,
    },
    /// Start, inspect, and cancel isolated runs via atomiumd Unix Socket JSON-RPC
    Run {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: RunCommands,
    },
    /// Import and inspect brokered host workspaces via atomiumd Unix Socket JSON-RPC
    Workspace {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: WorkspaceCommands,
    },
    /// Freeze and inspect read-only candidate snapshots via atomiumd Unix Socket JSON-RPC
    Candidate {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: CandidateCommands,
    },
    /// Request, list, and resolve candidate export approvals via atomiumd Unix Socket JSON-RPC
    Approval {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        action: ApprovalCommands,
    },
}

#[derive(Subcommand)]
enum GrantCommands {
    List {
        #[arg(long)]
        session_id: Option<String>,
    },
    Create {
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        path_prefix: String,
        #[arg(long, value_enum)]
        mode: GrantModeArg,
        #[arg(long)]
        expires_at_ms: Option<i64>,
        #[arg(long)]
        uses_left: Option<u32>,
        #[arg(long)]
        allowed_key: Vec<String>,
        #[arg(long, value_parser = query_pin)]
        pin: Vec<atomium_protocol::QueryPin>,
        #[arg(long)]
        allow_fragment: bool,
    },
    Revoke {
        grant_id: String,
    },
}

fn query_pin(value: &str) -> Result<atomium_protocol::QueryPin, &'static str> {
    let (key, value) = value.split_once('=').ok_or("pin must use KEY=VALUE")?;
    Ok(atomium_protocol::QueryPin {
        key: key.into(),
        value: value.into(),
    })
}

#[derive(Clone, Copy, ValueEnum)]
enum GrantModeArg {
    Allow,
    Ask,
    Deny,
}

#[derive(Subcommand)]
enum PortalCommands {
    Pending {
        #[arg(long)]
        session_id: Option<String>,
    },
    Decide {
        request_id: String,
        #[arg(value_enum)]
        decision: PortalDecisionArg,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum PortalDecisionArg {
    AllowOnce,
    Deny,
}

#[derive(Subcommand)]
enum PrivacyCommands {
    Matrix,
    Probe {
        #[arg(long = "probe-id")]
        probe_ids: Vec<String>,
    },
}

#[derive(Subcommand)]
enum DaemonCommands {
    Launchagent {
        #[command(subcommand)]
        action: launchagent::LaunchAgentAction,
    },
    Panic {
        #[arg(long)]
        reason: Option<String>,
    },
    PanicClear,
    Capabilities,
}

#[derive(Subcommand)]
enum SubscriptionCommands {
    /// Capture subscription credentials into the encrypted Vault and register a profile
    Capture {
        profile_id: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "antigravity")]
        agent_kind: String,
        #[arg(long, value_enum, default_value_t = StorageModeArg::IsolatedFile)]
        mode: StorageModeArg,
        #[arg(long)]
        relative_home_path: Option<String>,
        #[arg(long)]
        keychain_service: Option<String>,
        #[arg(long)]
        keychain_account: Option<String>,
        #[arg(long)]
        source_file: Option<PathBuf>,
        /// Optional enterprise upstream proxy reference
        #[arg(long)]
        upstream_proxy_id: Option<String>,
        /// Manual timezone (default: follow host)
        #[arg(long)]
        tz: Option<String>,
        /// Manual LANG / LC_ALL (default: follow host)
        #[arg(long)]
        lang: Option<String>,
    },
    /// List managed subscriptions, states, versions, and active leases
    List,
    /// Deprecated HostKeychainSlot compat mode: write a subscription into the host keychain slot
    Activate { profile_id: String },
    /// Launch a command bound to a managed subscription profile
    Run {
        profile_id: String,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long)]
        upstream_proxy: Option<String>,
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        #[arg(long)]
        timeout_ms: Option<i64>,
        #[arg(long)]
        wait: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum RunCommands {
    /// Start an isolated task run
    Start {
        #[arg(long)]
        profile: String,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long)]
        upstream_proxy: Option<String>,
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        #[arg(long)]
        timeout_ms: Option<i64>,
        #[arg(long)]
        wait: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// List persisted task runs
    List,
    /// Get a single task run record by run_id
    Get { run_id: String },
    /// Cancel a running task (revokes egress proxy first, then terminates child & cleans up)
    Cancel {
        run_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand)]
enum WorkspaceCommands {
    RetainedList,
    Rescue {
        retained_disk_id: String,
    },
    RetainedDiscard {
        retained_disk_id: String,
    },
    /// Import a host directory into the Workspace Broker and compute baseline_digest
    Import {
        source_dir: PathBuf,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long)]
        max_files: Option<u32>,
        #[arg(long)]
        max_total_bytes: Option<u64>,
        #[arg(long)]
        max_file_bytes: Option<u64>,
    },
    /// List imported workspace snapshots
    List,
    /// Show a single workspace snapshot by workspace_id
    Get {
        workspace_id: String,
    },
}

#[derive(Subcommand)]
enum CandidateCommands {
    /// Freeze a workspace's brokered working copy into a read-only candidate snapshot
    Freeze {
        workspace_id: String,
        #[arg(long)]
        run_id: Option<String>,
    },
    /// List frozen candidate snapshots
    List {
        #[arg(long)]
        workspace_id: Option<String>,
    },
    /// Show a candidate snapshot by candidate_id or --digest (for read-only review/build pickup)
    Show {
        candidate_id: Option<String>,
        #[arg(long)]
        digest: Option<String>,
    },
}

#[derive(Subcommand)]
enum ApprovalCommands {
    /// Create a persistent export approval request bound to a frozen candidate_digest
    Request {
        #[arg(long)]
        candidate_id: String,
        #[arg(long)]
        candidate_digest: String,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        action_kind: Option<String>,
        #[arg(long)]
        summary: Option<String>,
    },
    /// List pending approvals
    List,
    /// Approve (triggers baseline check + atomic export) or reject a pending approval
    Resolve {
        approval_id: String,
        #[arg(long)]
        candidate_digest: String,
        #[arg(long, conflicts_with = "reject")]
        approve: bool,
        #[arg(long, conflicts_with = "approve")]
        reject: bool,
        #[arg(long)]
        baseline_digest: Option<String>,
        #[arg(long)]
        patch_digest: Option<String>,
    },
}

fn resolve_socket_path(socket: Option<PathBuf>) -> PathBuf {
    socket.unwrap_or_else(|| {
        std::env::var("ATOMIUM_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir().join("atomiumd.sock"))
    })
}

async fn rpc_call(
    sock_path: &Path,
    method: &str,
    params: serde_json::Value,
) -> Result<JsonRpcResponse> {
    let mut stream = UnixStream::connect(sock_path).await?;
    let req = JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: serde_json::json!(1),
        method: method.into(),
        params,
    };
    stream
        .write_all((serde_json::to_string(&req)? + "\n").as_bytes())
        .await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Err(anyhow!("daemon closed socket without response"));
    }
    let resp: JsonRpcResponse = serde_json::from_str(line.trim())?;
    Ok(resp)
}

async fn rpc_call_expect_ok(
    sock_path: &Path,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let resp = rpc_call(sock_path, method, params).await?;
    if let Some(err) = resp.error {
        return Err(anyhow!("[{}] {}", err.code, err.message));
    }
    Ok(resp.result.unwrap_or(serde_json::Value::Null))
}

async fn wait_for_run_terminal(sock_path: &Path, run_id: &str) -> Result<serde_json::Value> {
    let stream = UnixStream::connect(sock_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut lines = BufReader::new(read_half).lines();

    let sub_req = JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: serde_json::json!(1),
        method: "events.subscribe".into(),
        params: serde_json::json!({ "after_seq": 0 }),
    };
    write_half
        .write_all((serde_json::to_string(&sub_req)? + "\n").as_bytes())
        .await?;
    write_half.flush().await?;

    let mut cursor = 0;
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(&line)?;
        if val.get("method").and_then(|v| v.as_str()) == Some("events.push") {
            if let Some(params) = val.get("params") {
                if let Some(ev) = consume_task_event(params, &mut cursor) {
                    if ev.run_id == run_id {
                        if let TaskEventPayload::StatusChanged { status, .. } = ev.payload {
                            if matches!(
                                status,
                                TaskStatus::Completed
                                    | TaskStatus::Stopped
                                    | TaskStatus::Interrupted
                                    | TaskStatus::CleanupUnverified
                                    | TaskStatus::Blocked
                            ) {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    rpc_call_expect_ok(
        sock_path,
        "runs.get",
        serde_json::json!({ "run_id": run_id }),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_run_start(
    sock_path: &Path,
    profile_id: String,
    workspace_id: Option<String>,
    upstream_proxy: Option<String>,
    allow_hosts: Vec<String>,
    timeout_ms: Option<i64>,
    wait: bool,
    command: Vec<String>,
) -> Result<()> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow!("command program is required"))?;
    let start_req = RunStartRequest {
        profile_id,
        program: program.clone(),
        args: args.to_vec(),
        env: HashMap::new(),
        workspace_id,
        upstream_proxy_addr: upstream_proxy,
        allowed_egress_hosts: allow_hosts,
        timeout_ms,
    };
    let started =
        rpc_call_expect_ok(sock_path, "runs.start", serde_json::to_value(start_req)?).await?;
    if wait {
        let run_id = started
            .get("run_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing run_id in runs.start response"))?;
        let final_record = wait_for_run_terminal(sock_path, run_id).await?;
        println!("{}", serde_json::to_string_pretty(&final_record)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&started)?);
    }
    Ok(())
}

async fn offline_probes() -> Result<(
    atomium_protocol::CapabilitiesReport,
    Vec<atomium_protocol::ProbeEvidence>,
)> {
    let Some(path) = std::env::var_os("ATOMIUM_L3_MANIFEST") else {
        return MacOsSeatbeltBackend.probe().await;
    };
    let config = atomium_runtime::L3VmConfig::from_manifest(path.into());
    let started = std::time::Instant::now();
    let checks = tokio::task::spawn_blocking(move || {
        config
            .identity()
            .and_then(|_| config.check_digest_rejection())
    })
    .await?;
    let passed = checks.is_ok();
    let os_build = if cfg!(target_os = "macos") {
        Some(atomium_runtime::probes::os_build().await?)
    } else {
        None
    };
    let caps = atomium_protocol::CapabilitiesReport {
        schema_version: "atomium-capabilities-v1".into(),
        os: std::env::consts::OS.into(),
        os_version: os_build.clone().unwrap_or_else(|| "unknown".into()),
        os_build,
        sbpl_template_digest: None,
        backend: "l3-linux-vm-offline-canary".into(),
        file_isolation: "unverified".into(),
        egress_enforcement: "unverified".into(),
        keychain_isolation: "unverified".into(),
        location_blocked: "unverified".into(),
        timezone_policy: "default_configured".into(),
        notes: vec!["Offline canary checks artifact pins and digest rejection. Live VM and daemon admission require P01..P12.".into()],
    };
    let evidence = atomium_protocol::ProbeEvidence {
        probe_id: "offline_artifact_digest".into(),
        passed,
        expected:
            "all provisioned artifacts match their pins and a changed guestd digest is rejected"
                .into(),
        actual: if passed {
            "artifact pins verified and changed digest rejected"
        } else {
            "artifact controls failed"
        }
        .into(),
        mandatory: Some(false),
        evidence_at_ms: Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis()
                .try_into()?,
        ),
        exit_code: None,
        detail: format!(
            "scope=offline_canary version=1 elapsed_ms={}",
            started.elapsed().as_millis()
        ),
    };
    Ok((caps, vec![evidence]))
}

fn emit_probe_evidence(
    out_dir: PathBuf,
    caps: &atomium_protocol::CapabilitiesReport,
    evidence: &[atomium_protocol::ProbeEvidence],
) -> Result<()> {
    std::fs::create_dir_all(&out_dir)?;
    std::fs::write(
        out_dir.join("capabilities.json"),
        serde_json::to_string_pretty(caps)? + "\n",
    )?;
    std::fs::write(
        out_dir.join("evidence.json"),
        serde_json::to_string_pretty(evidence)? + "\n",
    )?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor { emit_evidence } => {
            let (caps, evidences) = offline_probes().await?;
            if let Some(out_dir) = emit_evidence {
                emit_probe_evidence(out_dir, &caps, &evidences)?;
            }

            let passed = evidences.iter().filter(|e| e.passed).count();
            println!(
                "Doctor ({}): {}/{} probes passed",
                caps.backend,
                passed,
                evidences.len()
            );
            for ev in &evidences {
                println!(
                    "  [{}] {} -> {}",
                    if ev.passed { "PASS" } else { "FAIL" },
                    ev.probe_id,
                    ev.actual
                );
            }
            if passed != evidences.len() {
                std::process::exit(2);
            }
        }
        Commands::Probe { emit_evidence } => {
            let (caps, evidence) = offline_probes().await?;
            if let Some(out_dir) = emit_evidence {
                emit_probe_evidence(out_dir, &caps, &evidence)?;
            }
            if caps.backend == "l3-linux-vm-offline-canary" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"scope":"offline_canary","report":caps,"evidence":evidence})
                    )?
                );
                if evidence.iter().any(|e| !e.passed) {
                    std::process::exit(2);
                }
            } else {
                println!("{}", serde_json::to_string_pretty(&caps)?);
            }
        }
        Commands::Daemon { socket, action } => {
            if let Some(DaemonCommands::Launchagent { action }) = action {
                launchagent::run(action)?;
                return Ok(());
            }
            let (method, params) = match action {
                Some(DaemonCommands::Panic { reason }) => {
                    ("daemon.panic", serde_json::json!({"reason":reason}))
                }
                Some(DaemonCommands::PanicClear) => ("daemon.panic_clear", serde_json::json!({})),
                Some(DaemonCommands::Capabilities) => {
                    ("daemon.capabilities", serde_json::json!({}))
                }
                None => ("daemon.ping", serde_json::json!({})),
                _ => unreachable!(),
            };
            let sock = resolve_socket_path(socket);
            let resp = rpc_call(&sock, method, params).await?;
            println!("{}", serde_json::to_string(&resp)?);
        }
        Commands::Grant { socket, action } => {
            use atomium_protocol::{
                GrantCreateRequest, GrantMode, GrantScope, PortalKind, UrlQueryPolicy,
            };
            let (method, params) = match action {
                GrantCommands::List { session_id } => (
                    "grants.list",
                    serde_json::json!({ "session_id": session_id }),
                ),
                GrantCommands::Create {
                    session_id,
                    host,
                    path_prefix,
                    mode,
                    expires_at_ms,
                    uses_left,
                    allowed_key,
                    pin,
                    allow_fragment,
                } => (
                    "grants.create",
                    serde_json::to_value(GrantCreateRequest {
                        session_id,
                        portal: PortalKind::UrlOpen,
                        scope: GrantScope::UrlOpen {
                            host,
                            path_prefix,
                            query: UrlQueryPolicy {
                                allowed_keys: allowed_key,
                                pinned: pin,
                                allow_fragment,
                            },
                        },
                        mode: match mode {
                            GrantModeArg::Allow => GrantMode::Allow,
                            GrantModeArg::Ask => GrantMode::Ask,
                            GrantModeArg::Deny => GrantMode::Deny,
                        },
                        expires_at_ms,
                        uses_left,
                    })?,
                ),
                GrantCommands::Revoke { grant_id } => {
                    ("grants.revoke", serde_json::json!({ "grant_id": grant_id }))
                }
            };
            let result = rpc_call_expect_ok(&resolve_socket_path(socket), method, params).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::Portal { socket, action } => {
            let (method, params) = match action {
                PortalCommands::Pending { session_id } => (
                    "portals.pending",
                    serde_json::json!({ "session_id": session_id }),
                ),
                PortalCommands::Decide {
                    request_id,
                    decision,
                } => (
                    "portals.decide",
                    serde_json::json!({ "request_id": request_id, "decision": match decision {
                        PortalDecisionArg::AllowOnce => "allow_once",
                        PortalDecisionArg::Deny => "deny",
                    }}),
                ),
            };
            let result = rpc_call_expect_ok(&resolve_socket_path(socket), method, params).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::Capabilities { socket } => {
            let result = rpc_call_expect_ok(
                &resolve_socket_path(socket),
                "daemon.capabilities",
                serde_json::json!({}),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::Privacy { socket, action } => {
            let (method, params) = match action {
                PrivacyCommands::Matrix => ("privacy.matrix", serde_json::json!({})),
                PrivacyCommands::Probe { probe_ids } => (
                    "privacy.probe",
                    serde_json::json!({"probe_ids": if probe_ids.is_empty() { None } else { Some(probe_ids) }}),
                ),
            };
            let result = rpc_call_expect_ok(&resolve_socket_path(socket), method, params).await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::Profile { db } => {
            let db_path = db.unwrap_or_else(|| std::env::temp_dir().join("atomiumd.sqlite"));
            let store = ProfileStore::open(&db_path)?;
            let profiles = store.list()?;
            println!("{}", serde_json::to_string_pretty(&profiles)?);
        }
        Commands::Subscription { socket, action } => {
            let sock = resolve_socket_path(socket);
            match action {
                SubscriptionCommands::Capture {
                    profile_id,
                    name,
                    agent_kind,
                    mode,
                    relative_home_path,
                    keychain_service,
                    keychain_account,
                    source_file,
                    upstream_proxy_id,
                    tz,
                    lang,
                } => {
                    let storage_mode = match mode {
                        StorageModeArg::IsolatedFile => OAuthStorageMode::IsolatedFile {
                            relative_home_path: relative_home_path.unwrap_or_else(|| {
                                atomium_core::AGY_DEFAULT_RELATIVE_PATH.to_string()
                            }),
                        },
                        StorageModeArg::HostKeychainSlot => OAuthStorageMode::HostKeychainSlot {
                            service: keychain_service
                                .unwrap_or_else(|| atomium_core::AGY_KEYCHAIN_SERVICE.to_string()),
                            account: keychain_account
                                .unwrap_or_else(|| atomium_core::AGY_KEYCHAIN_ACCOUNT.to_string()),
                        },
                    };
                    let req = SubscriptionCaptureRequest {
                        profile_id,
                        display_name: name,
                        agent_kind: Some(agent_kind),
                        storage_mode: Some(storage_mode),
                        raw_secret_b64: None,
                        upstream_proxy_id,
                        timezone: tz,
                        lang,
                    };
                    let req = capture_source::prepare_capture_request(
                        req,
                        source_file.as_deref(),
                        &capture_source::HostKeychainReader,
                    )?;
                    let res = rpc_call_expect_ok(
                        &sock,
                        "subscriptions.capture",
                        serde_json::to_value(req)?,
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                SubscriptionCommands::List => {
                    let res =
                        rpc_call_expect_ok(&sock, "subscriptions.list", serde_json::json!({}))
                            .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                SubscriptionCommands::Activate { profile_id } => {
                    let req = SubscriptionActivateRequest { profile_id };
                    let res = rpc_call_expect_ok(
                        &sock,
                        "subscriptions.activate",
                        serde_json::to_value(req)?,
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                SubscriptionCommands::Run {
                    profile_id,
                    workspace_id,
                    upstream_proxy,
                    allow_hosts,
                    timeout_ms,
                    wait,
                    command,
                } => {
                    execute_run_start(
                        &sock,
                        profile_id,
                        workspace_id,
                        upstream_proxy,
                        allow_hosts,
                        timeout_ms,
                        wait,
                        command,
                    )
                    .await?;
                }
            }
        }
        Commands::Run { socket, action } => {
            let sock = resolve_socket_path(socket);
            match action {
                RunCommands::Start {
                    profile,
                    workspace_id,
                    upstream_proxy,
                    allow_hosts,
                    timeout_ms,
                    wait,
                    command,
                } => {
                    execute_run_start(
                        &sock,
                        profile,
                        workspace_id,
                        upstream_proxy,
                        allow_hosts,
                        timeout_ms,
                        wait,
                        command,
                    )
                    .await?;
                }
                RunCommands::List => {
                    let res = rpc_call_expect_ok(&sock, "runs.list", serde_json::json!({})).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                RunCommands::Get { run_id } => {
                    let res = rpc_call_expect_ok(
                        &sock,
                        "runs.get",
                        serde_json::json!({ "run_id": run_id }),
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                RunCommands::Cancel { run_id, reason } => {
                    let req = RunCancelRequest { run_id, reason };
                    let res = rpc_call_expect_ok(&sock, "runs.cancel", serde_json::to_value(req)?)
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }
        Commands::Workspace { socket, action } => {
            let sock = resolve_socket_path(socket);
            match action {
                WorkspaceCommands::Import {
                    source_dir,
                    workspace_id,
                    max_files,
                    max_total_bytes,
                    max_file_bytes,
                } => {
                    let limits = if max_files.is_some()
                        || max_total_bytes.is_some()
                        || max_file_bytes.is_some()
                    {
                        let def = WorkspaceImportLimits::default();
                        Some(WorkspaceImportLimits {
                            max_files: max_files.unwrap_or(def.max_files),
                            max_total_bytes: max_total_bytes.unwrap_or(def.max_total_bytes),
                            max_file_bytes: max_file_bytes.unwrap_or(def.max_file_bytes),
                        })
                    } else {
                        None
                    };
                    let req = WorkspaceImportRequest {
                        source_dir: source_dir.to_string_lossy().into_owned(),
                        workspace_id,
                        limits,
                    };
                    let res =
                        rpc_call_expect_ok(&sock, "workspaces.import", serde_json::to_value(req)?)
                            .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceCommands::RetainedList => {
                    let res = rpc_call_expect_ok(
                        &sock,
                        "workspaces.retained_list",
                        serde_json::json!({}),
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceCommands::Rescue { retained_disk_id } => {
                    let res = rpc_call_expect_ok(
                        &sock,
                        "workspaces.rescue",
                        serde_json::json!({ "retained_disk_id": retained_disk_id }),
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceCommands::RetainedDiscard { retained_disk_id } => {
                    let res = rpc_call_expect_ok(
                        &sock,
                        "workspaces.retained_discard",
                        serde_json::json!({ "retained_disk_id": retained_disk_id }),
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceCommands::List => {
                    let res =
                        rpc_call_expect_ok(&sock, "workspaces.list", serde_json::json!({})).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                WorkspaceCommands::Get { workspace_id } => {
                    let res = rpc_call_expect_ok(
                        &sock,
                        "workspaces.get",
                        serde_json::json!({ "workspace_id": workspace_id }),
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }
        Commands::Candidate { socket, action } => {
            let sock = resolve_socket_path(socket);
            match action {
                CandidateCommands::Freeze {
                    workspace_id,
                    run_id,
                } => {
                    let req = CandidateFreezeRequest {
                        workspace_id,
                        run_id,
                        limits: None,
                    };
                    let res =
                        rpc_call_expect_ok(&sock, "candidates.freeze", serde_json::to_value(req)?)
                            .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                CandidateCommands::List { workspace_id } => {
                    let params = match workspace_id {
                        Some(ws) => serde_json::json!({ "workspace_id": ws }),
                        None => serde_json::json!({}),
                    };
                    let res = rpc_call_expect_ok(&sock, "candidates.list", params).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                CandidateCommands::Show {
                    candidate_id,
                    digest,
                } => {
                    if candidate_id.is_none() && digest.is_none() {
                        return Err(anyhow!(
                            "either <candidate_id> or --digest <candidate_digest> is required"
                        ));
                    }
                    let mut params = serde_json::Map::new();
                    if let Some(cid) = candidate_id {
                        params.insert("candidate_id".into(), serde_json::Value::String(cid));
                    }
                    if let Some(d) = digest {
                        params.insert("candidate_digest".into(), serde_json::Value::String(d));
                    }
                    let res = rpc_call_expect_ok(
                        &sock,
                        "candidates.get",
                        serde_json::Value::Object(params),
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }
        Commands::Approval { socket, action } => {
            let sock = resolve_socket_path(socket);
            match action {
                ApprovalCommands::Request {
                    candidate_id,
                    candidate_digest,
                    run_id,
                    action_kind,
                    summary,
                } => {
                    let req = ApprovalCreateRequest {
                        candidate_id,
                        candidate_digest,
                        run_id,
                        action_kind,
                        summary,
                    };
                    let res =
                        rpc_call_expect_ok(&sock, "approvals.request", serde_json::to_value(req)?)
                            .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                ApprovalCommands::List => {
                    let res =
                        rpc_call_expect_ok(&sock, "approvals.list", serde_json::json!({})).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                ApprovalCommands::Resolve {
                    approval_id,
                    candidate_digest,
                    approve,
                    reject,
                    baseline_digest,
                    patch_digest,
                } => {
                    if !approve && !reject {
                        return Err(anyhow!("specify either --approve or --reject"));
                    }
                    let req = ApprovalResolveRequest {
                        approval_id,
                        candidate_digest,
                        approved: approve,
                        baseline_digest,
                        patch_digest,
                    };
                    let res =
                        rpc_call_expect_ok(&sock, "approvals.resolve", serde_json::to_value(req)?)
                            .await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }
    }
    Ok(())
}

// Advance the envelope cursor even when a newer daemon adds a payload type.
fn consume_task_event(params: &serde_json::Value, cursor: &mut i64) -> Option<TaskEvent> {
    let seq = params.get("seq")?.as_i64()?;
    *cursor = (*cursor).max(seq);
    let event_type = params.pointer("/payload/type")?.as_str()?;
    if !matches!(
        event_type,
        "status_changed"
            | "log_line"
            | "policy_denied"
            | "approval_requested"
            | "approval_resolved"
    ) {
        return None;
    }
    serde_json::from_value(params.clone()).ok()
}

#[cfg(test)]
mod forward_event_tests {
    use super::*;

    #[test]
    fn mixed_future_events_advance_cursor() {
        let mut cursor = 0;
        let mut delivered = Vec::new();
        for (seq, payload) in [
            (
                1,
                serde_json::json!({"type":"log_line", "stream":"stdout", "line":"first"}),
            ),
            (2, serde_json::json!({"type":"future_event"})),
            (
                3,
                serde_json::json!({"type":"status_changed", "status":"stopped", "reason":null}),
            ),
            (4, serde_json::json!({"type":"future_event"})),
        ] {
            let frame = serde_json::json!({"seq":seq,"run_id":"run-test","timestamp_ms":1,"payload":payload});
            if let Some(event) = consume_task_event(&frame, &mut cursor) {
                delivered.push(event.seq);
            }
        }
        assert_eq!(cursor, 4);
        assert_eq!(delivered, vec![1, 3]);
    }
}
