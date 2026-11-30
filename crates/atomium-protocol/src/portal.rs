use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

use crate::PortalKind;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum GrantMode {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(tag = "portal")]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub enum GrantScope {
    #[serde(rename = "url.open")]
    UrlOpen {
        host: String,
        path_prefix: String,
        query: UrlQueryPolicy,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct UrlQueryPolicy {
    pub allowed_keys: Vec<String>,
    pub pinned: Vec<QueryPin>,
    #[serde(default)]
    pub allow_fragment: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct QueryPin {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export)]
pub enum GrantOrigin {
    Template {
        template_id: String,
        catalog_version: String,
    },
    User,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Grant {
    pub grant_id: String,
    pub session_id: Option<String>,
    pub portal: PortalKind,
    pub scope: GrantScope,
    pub mode: GrantMode,
    pub origin: GrantOrigin,
    #[ts(type = "number | null")]
    pub expires_at_ms: Option<i64>,
    pub uses_left: Option<u32>,
    #[serde(default = "requires_presence")]
    pub requires_presence: bool,
    #[ts(type = "number")]
    pub created_at_ms: i64,
    #[ts(type = "number | null")]
    pub revoked_at_ms: Option<i64>,
}

fn requires_presence() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct UrlTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_redacted: String,
    pub url_digest: String,
    pub query_key_count: u32,
    pub has_fragment: bool,
}

impl std::fmt::Display for UrlTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}{}", self.scheme, self.host, self.path_redacted)
    }
}

#[derive(Serialize, Deserialize, TS)]
#[serde(tag = "portal", content = "params")]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub enum PortalAction {
    #[serde(rename = "url.open")]
    UrlOpen { url: String },
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct PortalInvokeRequest {
    pub action: PortalAction,
    #[ts(optional = nullable)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PortalRoute {
    AutoAllow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PortalDecision {
    AutoAllowed,
    Allowed,
    Denied,
    AskTimeout,
    Revoked,
    RateLimited,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PortalDecidedBy {
    Template,
    Grant,
    ControlPlane,
    Timeout,
    Panic,
    Policy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum GrantChange {
    Created,
    Revoked,
    Exhausted,
    Expired,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PortalOutcome {
    Opened,
    Denied,
    Timeout,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PortalInvokeResult {
    pub request_id: String,
    pub outcome: PortalOutcome,
    pub decided_by: PortalDecidedBy,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct PortalGrantsSelfRequest {}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct GrantSelfView {
    pub grant_id: String,
    pub portal: PortalKind,
    pub mode: GrantMode,
    pub host: String,
    pub path_prefix: String,
    pub uses_left: Option<u32>,
    #[ts(type = "number | null")]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PortalGrantsSelfResult {
    pub session_id: String,
    pub grants: Vec<GrantSelfView>,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct GrantListRequest {
    #[ts(optional = nullable)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct GrantListResult {
    pub grants: Vec<Grant>,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct GrantCreateRequest {
    pub session_id: String,
    pub portal: PortalKind,
    pub scope: GrantScope,
    pub mode: GrantMode,
    #[ts(optional = nullable, type = "number | null")]
    pub expires_at_ms: Option<i64>,
    #[ts(optional = nullable)]
    pub uses_left: Option<u32>,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct GrantRevokeRequest {
    pub grant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct GrantRevokeResult {
    pub revoked: bool,
    pub grant: Option<Grant>,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct PortalPendingRequest {
    #[ts(optional = nullable)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PortalPendingView {
    #[serde(flatten)]
    pub target: UrlTarget,
    pub request_id: String,
    pub session_id: String,
    pub query_preview: BTreeMap<String, String>,
    pub other_keys_count: u32,
    pub reason_untrusted: Option<String>,
    #[ts(type = "number")]
    pub requested_at_ms: i64,
    #[ts(type = "number")]
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PortalPendingResult {
    pub requests: Vec<PortalPendingView>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum PortalApproval {
    AllowOnce,
    Deny,
}

#[derive(Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct PortalDecideRequest {
    pub request_id: String,
    pub decision: PortalApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PortalDecideResult {
    pub request_id: String,
    pub decision: PortalApproval,
    pub opened: bool,
}
