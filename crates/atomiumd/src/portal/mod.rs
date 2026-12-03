mod socket;
mod url_policy;

pub(crate) use socket::{cleanup_stale_sockets, portal_parent, Shim};

use crate::redact::RunLogRedactor;
use crate::rpc::RpcErr;
use crate::state::{now_ms, DaemonState};
use atomium_protocol::*;
use percent_encoding::percent_decode_str;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{atomic::Ordering, Arc, Mutex as SyncMutex};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::process::{Child, Command};
use tokio::sync::{oneshot, watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use url_policy::{redact_text, validate_scope, ValidUrl, PUBLIC_QUERY};

const ASK_TIMEOUT: Duration = Duration::from_secs(120);
const OPENER_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn error(code: i32, kind: &'static str) -> RpcErr {
    (code, kind.into(), Some(serde_json::json!({ "kind": kind })))
}

fn database_error(_: anyhow::Error) -> RpcErr {
    error(-32000, "portal_database_error")
}

fn not_found() -> RpcErr {
    error(-32004, "portal_request_not_found")
}

pub(crate) struct OpenerCommand {
    program: &'static str,
    pub(crate) args: [String; 2],
    env: [(&'static str, std::ffi::OsString); 2],
    timeout: Duration,
    stdin_null: bool,
}

impl OpenerCommand {
    fn new(url: &ValidUrl) -> RpcResult<Self> {
        let home = std::env::var_os("HOME").ok_or_else(|| error(-32000, "opener_home_missing"))?;
        Ok(Self {
            program: "/usr/bin/open",
            args: ["-u".into(), url.canonical.as_str().into()],
            env: [("PATH", "/usr/bin:/bin".into()), ("HOME", home)],
            timeout: OPENER_TIMEOUT,
            stdin_null: true,
        })
    }
}

pub(crate) trait Opener: Send + Sync {
    fn spawn(&self, spec: OpenerCommand) -> std::io::Result<Child>;
}

pub(crate) struct SystemOpener;

impl Opener for SystemOpener {
    fn spawn(&self, spec: OpenerCommand) -> std::io::Result<Child> {
        Command::new(spec.program)
            .args(spec.args)
            .env_clear()
            .envs(spec.env)
            .stdin(if spec.stdin_null {
                Stdio::null()
            } else {
                Stdio::inherit()
            })
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
    }
}

type RpcResult<T> = Result<T, RpcErr>;
type InvokeResult = RpcResult<PortalInvokeResult>;

#[derive(Default)]
pub(crate) struct Portals {
    // The mutex is the opener gate. All lifecycle and authorization changes share this gate.
    gate: Mutex<HashMap<String, Session>>,
    pub(crate) shim: Option<Shim>,
    pub(crate) unavailable: Option<&'static str>,
    pub(crate) opener: Option<Arc<dyn Opener>>,
    pub(crate) upstream_credentials: SyncMutex<crate::redact::SecretRedactor>,
    #[cfg(test)]
    pub(crate) hooks: SyncMutex<OpenerHooks>,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct OpenerHooks {
    before_consume: Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>,
    pub(crate) after_commit: Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>,
    pub(crate) after_check: Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>,
    pub(crate) after_spawn: Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>,
}

pub(crate) struct BoundPortal {
    listener: UnixListener,
    node: socket::SocketNode,
}

impl BoundPortal {
    pub(crate) fn bind(policy: &atomium_runtime::PortalPolicy) -> RpcResult<Self> {
        let (listener, node) = socket::SocketNode::bind(&policy.socket)?;
        Ok(Self { listener, node })
    }
}

struct Listener {
    close: oneshot::Sender<()>,
    done: JoinHandle<u32>,
}

impl Listener {
    fn serve(bound: BoundPortal, state: Arc<DaemonState>, session_id: String) -> Self {
        let (close, mut closed) = oneshot::channel();
        let done = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            let BoundPortal { listener, node } = bound;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut closed => break,
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                    stream = listener.accept() => {
                        match stream {
                            Ok((stream, _)) if connections.len() < 32 => {
                                connections.spawn(crate::transport::handle_portal_connection(
                                    stream, session_id.clone(), state.clone(),
                                ));
                            }
                            Ok(_) => {}
                            Err(_) => {
                                tracing::warn!("portal listener accept failed");
                                break;
                            }
                        }
                    }
                }
            }
            drop(listener);
            while connections.try_join_next().is_some() {}
            let closed = connections.len() as u32;
            connections.shutdown().await;
            drop(node);
            closed
        });
        Self { close, done }
    }

    async fn shutdown(self) -> u32 {
        drop(self.close);
        match self.done.await {
            Ok(count) => count,
            Err(_) => {
                tracing::warn!("portal listener task failed");
                0
            }
        }
    }
}

pub(crate) enum Endpoint {
    Socket(BoundPortal),
    Vm(Arc<crate::l3::SandboxInstance>),
}

struct Session {
    run_id: String,
    session_id: String,
    end_ms: Option<i64>,
    listener: Option<Listener>,
    vm: Option<Arc<crate::l3::SandboxInstance>>,
    credentials: PortalCredentials,
    pending: HashMap<String, Pending>,
    attempts: VecDeque<Instant>,
    grant_queries: VecDeque<Instant>,
    total: u8,
    rate_limit_reported: bool,
    expired: std::collections::HashSet<String>,
}

pub(crate) struct PortalCredentials {
    pub(crate) redactor: Arc<SyncMutex<RunLogRedactor>>,
    pub(crate) home: PathBuf,
    pub(crate) projection: Option<String>,
}

struct Pending {
    view: PortalPendingView,
    expires: Instant,
    url: ValidUrl,
    result: watch::Sender<Option<InvokeResult>>,
}

impl Session {
    fn audit(&self, state: &DaemonState, payload: TaskEventPayload) -> RpcResult<()> {
        let event = state
            .leases()
            .append_session_event(
                &self.run_id,
                Some(&self.session_id),
                &payload,
                Duration::from_millis(100),
            )
            .map_err(database_error)?;
        state.broadcast_event(event);
        Ok(())
    }

    fn policy_denied(&self, state: &DaemonState, category: &str, detail: &str) -> RpcResult<()> {
        self.audit(
            state,
            TaskEventPayload::PolicyDenied {
                category: category.into(),
                detail: detail.into(),
            },
        )
    }

    fn grant_event(
        &self,
        state: &DaemonState,
        grant: &Grant,
        change: GrantChange,
    ) -> RpcResult<()> {
        self.audit(
            state,
            TaskEventPayload::GrantChanged {
                grant_id: grant.grant_id.clone(),
                session_id: self.session_id.clone(),
                change,
                uses_left: grant.uses_left,
            },
        )
    }

    fn request_event(
        &self,
        request_id: &str,
        target: &UrlTarget,
        route: PortalRoute,
        grant: Option<&Grant>,
    ) -> TaskEventPayload {
        tracing::debug!(request_id, target = %target, "portal request");
        TaskEventPayload::PortalRequested {
            request_id: request_id.into(),
            session_id: self.session_id.clone(),
            portal: PortalKind::UrlOpen,
            target: target.clone(),
            route,
            grant_id: grant.map(|grant| grant.grant_id.clone()),
        }
    }

    fn requested(
        &self,
        state: &DaemonState,
        request_id: &str,
        target: &UrlTarget,
        route: PortalRoute,
        grant: Option<&Grant>,
    ) -> RpcResult<()> {
        self.audit(state, self.request_event(request_id, target, route, grant))
    }

    fn decided(
        &self,
        state: &DaemonState,
        request_id: &str,
        decision: PortalDecision,
        decided_by: PortalDecidedBy,
        opened: bool,
    ) {
        if self
            .audit(
                state,
                TaskEventPayload::PortalDecided {
                    request_id: request_id.into(),
                    decision,
                    decided_by,
                    opened,
                },
            )
            .is_err()
        {
            tracing::warn!(request_id, "portal decision audit failed");
        }
    }

    fn reject_pending(
        &mut self,
        state: &DaemonState,
        request_id: &str,
        by: PortalDecidedBy,
        timed_out: bool,
    ) {
        if let Some(pending) = self.pending.remove(request_id) {
            let (decision, outcome) = if timed_out {
                (PortalDecision::AskTimeout, PortalOutcome::Timeout)
            } else {
                (PortalDecision::Denied, PortalOutcome::Denied)
            };
            self.decided(state, request_id, decision, by, false);
            pending
                .result
                .send_replace(Some(Ok(result(request_id, outcome, by))));
        }
    }

    fn prune_expired(&mut self, state: &DaemonState) {
        let now = Instant::now();
        let expired = self
            .pending
            .iter()
            .filter(|(_, p)| p.expires <= now)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in expired {
            self.reject_pending(state, &id, PortalDecidedBy::Timeout, true);
        }
    }

    fn admit(&mut self, state: &DaemonState) -> RpcResult<()> {
        let now = Instant::now();
        while self
            .attempts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(10))
        {
            self.attempts.pop_front();
        }
        if self.total >= 20 || self.attempts.len() == 3 {
            if !self.rate_limit_reported {
                self.policy_denied(state, "portal_rate_limited", "rate_limited")?;
                self.rate_limit_reported = true;
            }
            return Err(error(-32014, "rate_limited"));
        }
        self.attempts.push_back(now);
        self.total += 1;
        Ok(())
    }

    fn admit_read(&mut self) -> RpcResult<()> {
        let now = Instant::now();
        while self
            .grant_queries
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(10))
        {
            self.grant_queries.pop_front();
        }
        if self.grant_queries.len() >= 20 {
            return Err(error(-32014, "rate_limited"));
        }
        self.grant_queries.push_back(now);
        Ok(())
    }
}

fn result(
    request_id: &str,
    outcome: PortalOutcome,
    decided_by: PortalDecidedBy,
) -> PortalInvokeResult {
    PortalInvokeResult {
        request_id: request_id.into(),
        outcome,
        decided_by,
    }
}

pub(crate) async fn publish(
    state: &Arc<DaemonState>,
    run_id: &str,
    session_id: &str,
    end_ms: Option<i64>,
    bound: Endpoint,
    credentials: PortalCredentials,
    profile: &IdentityProfile,
) -> bool {
    let grants = template_grants(profile, session_id, now_ms(), end_ms);
    let wrote_grants = if !grants.is_empty() {
        let store = state.runs().clone();
        let run_id_owned = run_id.to_owned();
        let grants_clone = grants.clone();
        let wrote = matches!(
            tokio::task::spawn_blocking(move || {
                store.write_portal_grants(Some(&run_id_owned), &grants_clone)
            })
            .await,
            Ok(Ok(true))
        );
        if !wrote {
            tracing::warn!("portal template publication failed");
        }
        wrote
    } else {
        false
    };
    let mut gate = state.portals.gate.lock().await;
    let is_active = match &bound {
        Endpoint::Socket(_) => state
            .active_runs
            .lock()
            .await
            .get(run_id)
            .is_some_and(|run| !run.cancel_in_progress),
        Endpoint::Vm(vm) => vm.admit(|| ()).is_ok(),
    };
    if !is_active || state.panic_latched.load(Ordering::SeqCst) {
        drop(gate);
        drop(bound);
        if wrote_grants {
            let store = state.runs().clone();
            let run_id_owned = run_id.to_owned();
            let session_id_owned = session_id.to_owned();
            if tokio::task::spawn_blocking(move || {
                store.revoke_portal_sessions(&[(run_id_owned, session_id_owned, vec![])])
            })
            .await
            .is_err()
            {
                tracing::warn!("failed to revoke aborted portal template grants");
            }
        }
        return false;
    }
    let (listener, vm) = match bound {
        Endpoint::Socket(b) => (
            Some(Listener::serve(b, state.clone(), session_id.into())),
            None,
        ),
        Endpoint::Vm(vm) => (None, Some(vm)),
    };
    let session = Session {
        run_id: run_id.into(),
        session_id: session_id.into(),
        end_ms,
        listener,
        vm,
        credentials,
        pending: HashMap::new(),
        attempts: VecDeque::new(),
        grant_queries: VecDeque::new(),
        total: 0,
        rate_limit_reported: false,
        expired: Default::default(),
    };
    gate.insert(session_id.into(), session);
    drop(gate);
    if wrote_grants {
        for grant in &grants {
            if let Ok(event) = state.leases().append_session_event(
                run_id,
                Some(session_id),
                &TaskEventPayload::GrantChanged {
                    grant_id: grant.grant_id.clone(),
                    session_id: session_id.to_owned(),
                    change: GrantChange::Created,
                    uses_left: grant.uses_left,
                },
                Duration::from_millis(100),
            ) {
                state.broadcast_event(event);
            } else {
                tracing::warn!("portal template audit failed");
            }
        }
    }
    true
}

pub(crate) async fn close(
    state: &DaemonState,
    run_id: Option<&str>,
    by: PortalDecidedBy,
) -> (u32, u32) {
    let mut gate = state.portals.gate.lock().await;
    // Global panic owns its decisions and counters once the latch has been set.
    if run_id.is_some()
        && matches!(by, PortalDecidedBy::Policy)
        && state.panic_latched.load(Ordering::SeqCst)
    {
        return (0, 0);
    }
    let ids = gate
        .values()
        .filter(|session| run_id.is_none_or(|id| session.run_id == id))
        .map(|session| session.session_id.clone())
        .collect::<Vec<_>>();
    let mut listeners = JoinSet::new();
    let mut sessions = Vec::with_capacity(ids.len());
    let mut closed = 0;
    for id in ids {
        let session = gate.remove(&id).expect("registered portal");
        if let Some(vm) = &session.vm {
            closed += vm.closed_portals();
        }
        let decisions = session
            .pending
            .into_iter()
            .map(|(request_id, pending)| {
                pending.result.send_replace(Some(Ok(result(
                    &request_id,
                    PortalOutcome::Denied,
                    by,
                ))));
                TaskEventPayload::PortalDecided {
                    request_id,
                    decision: PortalDecision::Denied,
                    decided_by: by,
                    opened: false,
                }
            })
            .collect();
        sessions.push((session.run_id, id, decisions));
        if let Some(listener) = session.listener {
            listeners.spawn(listener.shutdown());
        }
    }
    drop(gate);
    while let Some(Ok(count)) = listeners.join_next().await {
        closed += count;
    }
    let revoked = if sessions.is_empty() {
        0
    } else {
        let store = state.runs().clone();
        match tokio::task::spawn_blocking(move || store.revoke_portal_sessions(&sessions)).await {
            Ok(Ok((count, events))) => {
                for event in events {
                    state.broadcast_event(event);
                }
                count
            }
            _ => {
                tracing::warn!("failed to persist portal shutdown audit");
                0
            }
        }
    };
    (revoked, closed)
}

fn template_grants(
    profile: &IdentityProfile,
    session_id: &str,
    now: i64,
    end: Option<i64>,
) -> Vec<Grant> {
    struct Template {
        id: &'static str,
        version: &'static str,
        host: &'static str,
        path: &'static str,
        keys: &'static [&'static str],
        pins: &'static [(&'static str, &'static str)],
    }
    // P1.2 registers observed OAuth first hops. Unverified candidates never issue grants.
    const CODEX: &[Template] = &[];
    const AGY: &[Template] = &[];
    if !matches!(profile.credential, CredentialSpec::OauthSnapshot { .. }) {
        return vec![];
    }
    let catalog = match profile.agent_kind.as_str() {
        "codex" => CODEX,
        "agy" | "antigravity" => AGY,
        _ => &[],
    };
    catalog
        .iter()
        .filter_map(|template| {
            let pin = |key: &str| {
                template
                    .pins
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| *value)
            };
            if pin("client_id").is_none_or(str::is_empty)
                || pin("response_type").is_none_or(str::is_empty)
                || (template.keys.contains(&"scope") && pin("scope").is_none())
                || (template.keys.contains(&"redirect_uri")
                    && pin("redirect_uri").is_none_or(|uri| ValidUrl::parse(uri).is_err()))
            {
                return None;
            }
            let scope = GrantScope::UrlOpen {
                host: template.host.into(),
                path_prefix: template.path.into(),
                query: UrlQueryPolicy {
                    allowed_keys: template.keys.iter().map(|key| (*key).into()).collect(),
                    pinned: template
                        .pins
                        .iter()
                        .map(|(key, value)| QueryPin {
                            key: (*key).into(),
                            value: (*value).into(),
                        })
                        .collect(),
                    allow_fragment: false,
                },
            };
            validate_scope(&scope).ok()?;
            Some(Grant {
                grant_id: format!("grant-{}", uuid::Uuid::now_v7()),
                session_id: Some(session_id.into()),
                portal: PortalKind::UrlOpen,
                scope,
                mode: GrantMode::Allow,
                origin: GrantOrigin::Template {
                    template_id: template.id.into(),
                    catalog_version: template.version.into(),
                },
                expires_at_ms: Some(end.unwrap_or(i64::MAX).min(now + 15 * 60 * 1000)),
                uses_left: Some(3),
                requires_presence: false,
                created_at_ms: now,
                revoked_at_ms: None,
            })
        })
        .collect()
}

pub(crate) async fn audit_spoof(state: &DaemonState, session_id: &str) {
    let mut gate = state.portals.gate.lock().await;
    if let Some(session) = gate.get_mut(session_id) {
        if session.admit(state).is_ok()
            && session
                .policy_denied(state, "portal_spoofed_identity", "invalid_parameters")
                .is_err()
        {
            tracing::warn!("portal identity audit failed");
        }
    }
}

pub(crate) async fn grants_self(
    state: &DaemonState,
    session_id: &str,
) -> RpcResult<PortalGrantsSelfResult> {
    let mut gate = state.portals.gate.lock().await;
    gate.get_mut(session_id)
        .ok_or_else(not_found)?
        .admit_read()?;
    drop(gate);
    let now = now_ms();
    let grants = state
        .runs()
        .portal_grants(Some(session_id))
        .map_err(database_error)?
        .into_iter()
        .filter(|grant| active(grant, now))
        .map(|grant| {
            let GrantScope::UrlOpen {
                host, path_prefix, ..
            } = grant.scope;
            GrantSelfView {
                grant_id: grant.grant_id,
                portal: grant.portal,
                mode: grant.mode,
                host,
                path_prefix,
                uses_left: grant.uses_left,
                expires_at_ms: grant.expires_at_ms,
            }
        })
        .collect();
    Ok(PortalGrantsSelfResult {
        session_id: session_id.into(),
        grants,
    })
}

pub(crate) async fn create(state: &DaemonState, req: GrantCreateRequest) -> RpcResult<Grant> {
    let gate = state.portals.gate.lock().await;
    if state.panic_latched.load(Ordering::SeqCst) {
        return Err(crate::isolation::panic_error());
    }
    if req.session_id.is_empty() {
        return Err(error(-32602, "invalid_session_id"));
    }
    let session = gate.get(&req.session_id).ok_or_else(not_found)?;
    let redactor = credential_redactor(state, session)?;
    let GrantScope::UrlOpen {
        host,
        path_prefix,
        query,
    } = &req.scope;
    if [host, path_prefix]
        .into_iter()
        .chain(&query.allowed_keys)
        .chain(query.pinned.iter().flat_map(|pin| [&pin.key, &pin.value]))
        .any(|value| contains_credential(&redactor, value))
    {
        session.policy_denied(state, "portal_credential_in_grant", "credential_in_grant")?;
        return Err(error(-32014, "credential_in_grant"));
    }
    validate_scope(&req.scope).map_err(|detail| error(-32602, detail))?;
    let now = now_ms();
    let expiry_limit = session.end_ms.unwrap_or(i64::MAX).min(now + 3_600_000);
    if (req.mode == GrantMode::Allow
        && (!req.uses_left.is_some_and(|uses| (1..=5).contains(&uses))
            || !req
                .expires_at_ms
                .is_some_and(|end| (now..=expiry_limit).contains(&end) && end > now)))
        || req.expires_at_ms.is_some_and(|end| end <= now)
    {
        return Err(error(-32602, "invalid_grant_limits"));
    }
    let grant = Grant {
        grant_id: format!("grant-{}", uuid::Uuid::now_v7()),
        session_id: Some(req.session_id),
        portal: req.portal,
        scope: req.scope,
        mode: req.mode,
        origin: GrantOrigin::User,
        expires_at_ms: req.expires_at_ms,
        uses_left: req.uses_left,
        requires_presence: false,
        created_at_ms: now,
        revoked_at_ms: None,
    };
    if !state
        .runs()
        .write_portal_grants(Some(&session.run_id), std::slice::from_ref(&grant))
        .map_err(database_error)?
    {
        return Err(not_found());
    }
    session.grant_event(state, &grant, GrantChange::Created)?;
    Ok(grant)
}

pub(crate) async fn revoke(
    state: &DaemonState,
    req: GrantRevokeRequest,
) -> RpcResult<GrantRevokeResult> {
    let gate = state.portals.gate.lock().await;
    let grant = state
        .runs()
        .portal_grants(None)
        .map_err(database_error)?
        .into_iter()
        .find(|grant| grant.grant_id == req.grant_id);
    let Some(mut grant) = grant else {
        return Ok(GrantRevokeResult {
            revoked: false,
            grant: None,
        });
    };
    let revoked = grant.revoked_at_ms.is_none();
    if revoked {
        grant.revoked_at_ms = Some(now_ms());
        state
            .runs()
            .write_portal_grants(None, std::slice::from_ref(&grant))
            .map_err(database_error)?;
        if let Some(session) = grant.session_id.as_ref().and_then(|id| gate.get(id)) {
            session.grant_event(state, &grant, GrantChange::Revoked)?;
        }
    }
    Ok(GrantRevokeResult {
        revoked,
        grant: Some(grant),
    })
}

fn active(grant: &Grant, now: i64) -> bool {
    grant.revoked_at_ms.is_none() && grant.expires_at_ms.is_none_or(|end| end > now)
}

enum Route<'a> {
    Deny(&'a Grant),
    Allow(&'a Grant),
    Revoked(&'a Grant),
    Ask,
}

fn route<'a>(grants: &'a [Grant], url: &ValidUrl, now: i64) -> Route<'a> {
    let matched = || {
        grants.iter().filter(|grant| {
            if grant.mode == GrantMode::Deny
                || (grant.mode == GrantMode::Allow && grant.revoked_at_ms.is_some())
            {
                url.matches_scope(&grant.scope)
            } else {
                url.matches(&grant.scope)
            }
        })
    };
    if let Some(deny) = matched().find(|g| g.mode == GrantMode::Deny && active(g, now)) {
        return Route::Deny(deny);
    }
    if let Some(allow) = matched()
        .filter(|g| {
            g.mode == GrantMode::Allow
                && active(g, now)
                && !g.requires_presence
                && g.uses_left.unwrap_or(0) > 0
        })
        .min_by_key(|g| (g.expires_at_ms, &g.grant_id))
    {
        return Route::Allow(allow);
    }
    if let Some(revoked) =
        matched().find(|g| g.mode == GrantMode::Allow && g.revoked_at_ms.is_some())
    {
        return Route::Revoked(revoked);
    }
    Route::Ask
}

fn pending_view(
    session: &Session,
    request_id: &str,
    url: &ValidUrl,
    target: UrlTarget,
    reason: Option<&str>,
    redactor: &crate::redact::SecretRedactor,
    now: i64,
) -> PortalPendingView {
    let mut query_preview = std::collections::BTreeMap::new();
    let mut other_keys_count = 0;
    for (key, value) in url.canonical.query_pairs() {
        if PUBLIC_QUERY.contains(&key.as_ref()) {
            let value = redact_text(&value, 256, redactor);
            query_preview
                .entry(key.into_owned())
                .and_modify(|previous: &mut String| {
                    let prior = previous.strip_prefix("[duplicate] ").unwrap_or(previous);
                    *previous = url_policy::truncate(format!("[duplicate] {prior} | {value}"), 256);
                })
                .or_insert(value);
        } else {
            other_keys_count += 1;
        }
    }
    PortalPendingView {
        target,
        request_id: request_id.into(),
        session_id: session.session_id.clone(),
        query_preview,
        other_keys_count,
        reason_untrusted: reason.map(|text| redact_text(text, 200, redactor)),
        requested_at_ms: now,
        expires_at_ms: now + ASK_TIMEOUT.as_millis() as i64,
    }
}

fn credential_redactor(
    state: &DaemonState,
    session: &Session,
) -> RpcResult<crate::redact::SecretRedactor> {
    let credentials = &session.credentials;
    let mut current = credentials
        .redactor
        .lock()
        .map_err(|_| error(-32014, "policy_denied"))?;
    if current
        .refresh(&credentials.home, credentials.projection.as_deref())
        .is_err()
        || current.digest_only
    {
        session.policy_denied(
            state,
            "portal_credential_guard_unavailable",
            "policy_denied",
        )?;
        return Err(error(-32014, "policy_denied"));
    }
    let upstream = state
        .portals
        .upstream_credentials
        .lock()
        .map_err(|_| error(-32014, "policy_denied"))?;
    let mut redactor = current.redactor.clone();
    redactor.extend_known_credentials(&upstream);
    redactor.extend_known_credentials(
        &*state
            .l3
            .known_credentials
            .lock()
            .map_err(|_| error(-32014, "policy_denied"))?,
    );
    Ok(redactor)
}

fn contains_credential(redactor: &crate::redact::SecretRedactor, value: &str) -> bool {
    redactor.contains_known_credential(value.as_bytes())
        || redactor.contains_known_credential(&percent_decode_str(value).collect::<Vec<_>>())
}

fn refresh_guard(
    state: &DaemonState,
    session: &Session,
    url: &ValidUrl,
) -> RpcResult<crate::redact::SecretRedactor> {
    let redactor = credential_redactor(state, session)?;
    if [url.raw.as_str(), url.canonical.as_str()]
        .into_iter()
        .any(|value| contains_credential(&redactor, value))
    {
        session.policy_denied(state, "portal_credential_in_url", "credential_in_url")?;
        return Err(error(-32014, "credential_in_url"));
    }
    Ok(redactor)
}

pub(crate) async fn invoke(
    state: &Arc<DaemonState>,
    session_id: &str,
    req: PortalInvokeRequest,
) -> InvokeResult {
    let mut gate = state.portals.gate.lock().await;
    let session = gate.get_mut(session_id).ok_or_else(not_found)?;
    if state.panic_latched.load(Ordering::SeqCst) {
        return Err(crate::isolation::panic_error());
    }
    session.admit(state)?;
    let PortalAction::UrlOpen { url: raw } = req.action;
    let redactor = credential_redactor(state, session)?;
    let check_url = |v: &str| -> RpcResult<()> {
        if contains_credential(&redactor, v) {
            session.policy_denied(state, "portal_credential_in_url", "credential_in_url")?;
            return Err(error(-32014, "credential_in_url"));
        }
        Ok(())
    };
    check_url(&raw)?;
    let url = ValidUrl::parse(&raw).map_err(|reason| {
        if session
            .policy_denied(state, "portal_invalid_url", reason)
            .is_err()
        {
            tracing::warn!("portal invalid URL audit failed");
        }
        error(-32602, "portal_invalid_url")
    })?;
    check_url(url.canonical.as_str())?;
    let target = url.target(&redactor);
    let now = now_ms();
    let grants = state
        .runs()
        .portal_grants(Some(session_id))
        .map_err(database_error)?;
    for grant in &grants {
        if grant.revoked_at_ms.is_none()
            && grant.expires_at_ms.is_some_and(|end| end <= now)
            && session.expired.insert(grant.grant_id.clone())
        {
            session.grant_event(state, grant, GrantChange::Expired)?;
        }
    }
    let request_id = format!("preq-{}", uuid::Uuid::now_v7());
    let mut consumed;
    let route = match route(&grants, &url, now) {
        Route::Allow(grant) => {
            #[cfg(test)]
            {
                let hook = state
                    .portals
                    .hooks
                    .lock()
                    .expect("opener hooks")
                    .before_consume
                    .take();
                rendezvous(hook).await;
            }
            use atomium_core::store::GrantConsumption;
            let requested =
                session.request_event(&request_id, &target, PortalRoute::AutoAllow, Some(grant));
            match state
                .runs()
                .consume_portal_grant(&session.run_id, &grant.grant_id, &requested)
                .map_err(database_error)?
            {
                GrantConsumption::Consumed {
                    remaining,
                    requested,
                } => {
                    state.broadcast_event(*requested);
                    consumed = grant.clone();
                    consumed.uses_left = Some(remaining);
                    Route::Allow(&consumed)
                }
                GrantConsumption::Unavailable => Route::Ask,
                GrantConsumption::Revoked => Route::Revoked(grant),
                GrantConsumption::RunEnded => return Err(not_found()),
            }
        }
        other => other,
    };
    match route {
        Route::Allow(grant) => {
            let completion = begin_open(state, session, &request_id, &url, Some(grant)).await?;
            drop(gate);
            completion
                .await
                .map_err(|_| error(-32000, "opener_task_failed"))?
        }
        Route::Deny(grant) | Route::Revoked(grant) => {
            let revoked = matches!(route, Route::Revoked(_));
            session.requested(state, &request_id, &target, PortalRoute::Deny, Some(grant))?;
            session.decided(
                state,
                &request_id,
                if revoked {
                    PortalDecision::Revoked
                } else {
                    PortalDecision::Denied
                },
                PortalDecidedBy::Grant,
                false,
            );
            Err(if revoked {
                error(-32015, "grant_revoked")
            } else {
                error(-32014, "policy_denied")
            })
        }
        Route::Ask => {
            session.prune_expired(state);
            let receiver = if let Some(existing) = session.pending.values().find(|p| {
                p.view.target.url_digest == target.url_digest && p.expires > Instant::now()
            }) {
                existing.result.subscribe()
            } else {
                if session.pending.len() >= 2 {
                    session.requested(state, &request_id, &target, PortalRoute::Deny, None)?;
                    session.decided(
                        state,
                        &request_id,
                        PortalDecision::RateLimited,
                        PortalDecidedBy::Policy,
                        false,
                    );
                    return Err(error(-32014, "rate_limited"));
                }
                let view = pending_view(
                    session,
                    &request_id,
                    &url,
                    target,
                    req.reason.as_deref(),
                    &redactor,
                    now,
                );
                session.requested(state, &request_id, &view.target, PortalRoute::Ask, None)?;
                let (sender, receiver) = watch::channel(None);
                let expires = Instant::now() + ASK_TIMEOUT;
                session.pending.insert(
                    request_id.clone(),
                    Pending {
                        view,
                        expires,
                        url,
                        result: sender,
                    },
                );
                let state = Arc::downgrade(state);
                let sid = session_id.to_owned();
                let id = request_id.clone();
                tokio::spawn(async move {
                    tokio::time::sleep_until(expires).await;
                    if let Some(state) = state.upgrade() {
                        if let Some(session) = state.portals.gate.lock().await.get_mut(&sid) {
                            session.reject_pending(&state, &id, PortalDecidedBy::Timeout, true);
                        }
                    }
                });
                receiver
            };
            drop(gate);
            wait_for_decision(receiver).await
        }
    }
}

async fn wait_for_decision(mut receiver: watch::Receiver<Option<InvokeResult>>) -> InvokeResult {
    receiver
        .wait_for(Option::is_some)
        .await
        .map_err(|_| error(-32004, "portal_request_not_found"))?
        .clone()
        .expect("decision predicate guaranteed a result")
}

pub(crate) async fn pending(
    state: &DaemonState,
    filter: PortalPendingRequest,
) -> PortalPendingResult {
    let mut gate = state.portals.gate.lock().await;
    for session in gate.values_mut() {
        session.prune_expired(state);
    }
    let now = Instant::now();
    let mut requests = gate
        .values()
        .filter(|s| {
            filter
                .session_id
                .as_ref()
                .is_none_or(|id| id == &s.session_id)
        })
        .flat_map(|s| {
            s.pending
                .values()
                .filter(|p| p.expires > now)
                .map(|p| p.view.clone())
        })
        .collect::<Vec<_>>();
    requests.sort_by_key(|p| (p.requested_at_ms, p.request_id.clone()));
    PortalPendingResult { requests }
}

pub(crate) async fn decide(
    state: &DaemonState,
    req: PortalDecideRequest,
) -> RpcResult<PortalDecideResult> {
    let mut gate = state.portals.gate.lock().await;
    for session in gate.values_mut() {
        session.prune_expired(state);
    }
    let session = gate
        .values_mut()
        .find(|s| s.pending.contains_key(&req.request_id))
        .ok_or_else(not_found)?;
    let pending = session
        .pending
        .get(&req.request_id)
        .expect("pending request");
    if pending.expires <= Instant::now() {
        session.reject_pending(state, &req.request_id, PortalDecidedBy::Timeout, true);
        return Err(not_found());
    }
    let opened = match req.decision {
        PortalApproval::Deny => {
            session.reject_pending(state, &req.request_id, PortalDecidedBy::ControlPlane, false);
            false
        }
        PortalApproval::AllowOnce => {
            let pending = session
                .pending
                .remove(&req.request_id)
                .expect("pending request");
            let completion = begin_open(state, session, &req.request_id, &pending.url, None).await;
            match completion {
                Ok(completion) => {
                    let mut receiver = pending.result.subscribe();
                    tokio::spawn(async move {
                        let result = completion
                            .await
                            .unwrap_or_else(|_| Err(error(-32000, "opener_task_failed")));
                        pending.result.send_replace(Some(result));
                    });
                    drop(gate);
                    let value = receiver
                        .wait_for(Option::is_some)
                        .await
                        .map_err(|_| error(-32000, "opener_task_failed"))?;
                    matches!(&*value, Some(Ok(result)) if matches!(result.outcome, PortalOutcome::Opened))
                }
                Err(err) => {
                    pending.result.send_replace(Some(Err(err.clone())));
                    return Err(err);
                }
            }
        }
    };
    Ok(PortalDecideResult {
        request_id: req.request_id,
        decision: req.decision,
        opened,
    })
}

async fn begin_open(
    state: &DaemonState,
    session: &Session,
    id: &str,
    url: &ValidUrl,
    grant: Option<&Grant>,
) -> RpcResult<JoinHandle<InvokeResult>> {
    let by = match grant.as_ref().map(|g| &g.origin) {
        Some(GrantOrigin::Template { .. }) => PortalDecidedBy::Template,
        Some(GrantOrigin::User) => PortalDecidedBy::Grant,
        None => PortalDecidedBy::ControlPlane,
    };
    if session.end_ms.is_some_and(|end| now_ms() >= end) {
        session.decided(
            state,
            id,
            PortalDecision::Denied,
            PortalDecidedBy::Policy,
            false,
        );
        return Err(not_found());
    }
    {
        refresh_guard(state, session, url).inspect_err(|_| {
            session.decided(
                state,
                id,
                PortalDecision::Denied,
                PortalDecidedBy::Policy,
                false,
            );
        })?;
    }
    let command = OpenerCommand::new(url).inspect_err(|_| {
        session.decided(
            state,
            id,
            PortalDecision::Denied,
            PortalDecidedBy::Policy,
            false,
        );
    })?;
    if state.panic_latched.load(Ordering::SeqCst) {
        session.decided(
            state,
            id,
            PortalDecision::Denied,
            PortalDecidedBy::Panic,
            false,
        );
        return Err(crate::isolation::panic_error());
    }
    if grant.is_none()
        && !state
            .runs()
            .write_portal_grants(Some(&session.run_id), &[])
            .map_err(database_error)
            .inspect_err(|_| {
                session.decided(
                    state,
                    id,
                    PortalDecision::Denied,
                    PortalDecidedBy::Policy,
                    false,
                );
            })?
    {
        session.decided(
            state,
            id,
            PortalDecision::Denied,
            PortalDecidedBy::Policy,
            false,
        );
        return Err(not_found());
    }

    #[cfg(test)]
    {
        let hook = state
            .portals
            .hooks
            .lock()
            .expect("opener hooks")
            .after_commit
            .take();
        rendezvous(hook).await;
    }
    let timeout = command.timeout;
    #[cfg(test)]
    let latch_at_hook = {
        let hook = state
            .portals
            .hooks
            .lock()
            .expect("opener hooks")
            .after_check
            .take();
        if hook.is_some() {
            let latched = state.panic_latched.load(Ordering::SeqCst);
            rendezvous(hook).await;
            Some(latched)
        } else {
            None
        }
    };
    let spawn = || {
        let known = state
            .l3
            .known_credentials
            .lock()
            .map_err(|_| error(-32014, "policy_denied"))?;
        if [url.raw.as_str(), url.canonical.as_str()]
            .into_iter()
            .any(|v| contains_credential(&known, v))
        {
            return Err(error(-32014, "credential_in_url"));
        }
        let _fd_guard = atomium_vm_proto::rights::spawn_fd_lock();
        #[cfg(test)]
        let latched = latch_at_hook.unwrap_or_else(|| state.panic_latched.load(Ordering::SeqCst));
        #[cfg(not(test))]
        let latched = state.panic_latched.load(Ordering::SeqCst);
        // E-33 linearizes here while descriptor adoption is excluded.
        let child = if latched {
            Err(crate::isolation::panic_error())
        } else {
            state
                .portals
                .opener
                .as_ref()
                .ok_or_else(|| error(-32000, "opener_unavailable"))
                .and_then(|opener| {
                    opener
                        .spawn(command)
                        .map_err(|_| error(-32000, "opener_spawn_failed"))
                })
        };
        Ok((latched, child))
    };
    let (latched, child) = if let Some(vm) = &session.vm {
        vm.admit(spawn).map_err(|_| not_found())?
    } else {
        spawn()
    }?;
    if latched {
        session.decided(
            state,
            id,
            PortalDecision::Denied,
            PortalDecidedBy::Panic,
            false,
        );
    } else if state.portals.opener.is_none() {
        session.decided(
            state,
            id,
            PortalDecision::Denied,
            PortalDecidedBy::Policy,
            false,
        );
        return Err(error(-32000, "opener_unavailable"));
    }
    #[cfg(test)]
    {
        let hook = state
            .portals
            .hooks
            .lock()
            .expect("opener hooks")
            .after_spawn
            .take();
        rendezvous(hook).await;
    }
    if let Some(grant) = grant.as_ref().filter(|grant| grant.uses_left == Some(0)) {
        if session
            .grant_event(state, grant, GrantChange::Exhausted)
            .is_err()
        {
            tracing::warn!("portal exhaustion audit failed");
        }
    }
    if !latched {
        let decision = match (&child, grant.is_some()) {
            (Ok(_), true) => PortalDecision::AutoAllowed,
            (Ok(_), false) => PortalDecision::Allowed,
            (Err(_), _) => PortalDecision::Denied,
        };
        session.decided(state, id, decision, by, child.is_ok());
    }
    let mut child = child?;
    let id = id.to_owned();
    Ok(tokio::spawn(async move {
        let outcome = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) if status.success() => PortalOutcome::Opened,
            Err(_) => {
                if child.kill().await.is_err() {
                    tracing::warn!("timed out opener could not be reaped");
                }
                PortalOutcome::Timeout
            }
            _ => PortalOutcome::Denied,
        };
        Ok(result(&id, outcome, by))
    }))
}

#[cfg(test)]
async fn rendezvous(hook: Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>) {
    if let Some((entered, release)) = hook {
        entered.wait().await;
        release.wait().await;
    }
}

#[cfg(test)]
mod tests;
