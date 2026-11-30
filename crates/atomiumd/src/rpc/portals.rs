use atomium_protocol::*;
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Arc;

use crate::portal;
use crate::rpc::{object_params, rpc_err, rpc_err_with_data, rpc_ok, RpcErr};
use crate::state::DaemonState;

fn params<T: DeserializeOwned>(request: &JsonRpcRequest) -> Result<T, RpcErr> {
    serde_json::from_value(object_params(&request.params))
        .map_err(|_| portal::error(-32602, "invalid_portal_parameters"))
}

fn response<T: Serialize>(req: &JsonRpcRequest, result: Result<T, RpcErr>) -> JsonRpcResponse {
    match result {
        Ok(value) => rpc_ok(req.id.clone(), serde_json::json!(value)),
        Err((code, message, data)) => rpc_err_with_data(req.id.clone(), code, message, data),
    }
}

pub(crate) async fn dispatch_portal(
    session_id: &str,
    req: &JsonRpcRequest,
    state: &Arc<DaemonState>,
) -> JsonRpcResponse {
    match req.method.as_str() {
        "portals.grants_self" => {
            let result = match params::<PortalGrantsSelfRequest>(req) {
                Ok(_) => portal::grants_self(state, session_id).await,
                Err(error) => {
                    portal::audit_spoof(state, session_id).await;
                    Err(error)
                }
            };
            response(req, result)
        }
        "portals.invoke" => {
            let result = match params::<PortalInvokeRequest>(req) {
                Ok(input) => portal::invoke(state, session_id, input).await,
                Err(error) => {
                    portal::audit_spoof(state, session_id).await;
                    Err(error)
                }
            };
            response(req, result)
        }
        _ => rpc_err(req.id.clone(), -32601, "portal method not found".into()),
    }
}

pub(crate) async fn dispatch_control(
    req: &JsonRpcRequest,
    state: &Arc<DaemonState>,
) -> JsonRpcResponse {
    macro_rules! dispatch {
        ($ty:ty, $input:ident => $body:expr) => {{
            let result = match params::<$ty>(req) {
                Ok($input) => $body,
                Err(error) => Err(error),
            };
            response(req, result)
        }};
    }
    match req.method.as_str() {
        "grants.list" => dispatch!(GrantListRequest, input =>
            state.runs().portal_grants(input.session_id.as_deref())
                .map(|grants| GrantListResult { grants })
                .map_err(|_| portal::error(-32000, "portal_database_error"))
        ),
        "grants.create" => {
            dispatch!(GrantCreateRequest, input => portal::create(state, input).await)
        }
        "grants.revoke" => {
            dispatch!(GrantRevokeRequest, input => portal::revoke(state, input).await)
        }
        "portals.pending" => {
            dispatch!(PortalPendingRequest, input => Ok(portal::pending(state, input).await))
        }
        "portals.decide" => {
            dispatch!(PortalDecideRequest, input => portal::decide(state, input).await)
        }
        _ => unreachable!("control dispatcher routes registered portal methods"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn portal_dispatcher_physically_excludes_control_plane_methods() {
        let root =
            std::env::temp_dir().join(format!("atomium-portal-rpc-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&root).unwrap();
        let state = Arc::new(DaemonState::open(&root.join("state.sqlite")).unwrap());

        for method in crate::rpc::CONTROL_METHODS.iter().copied().chain([
            "sessions.start",
            "sessions.stop",
            "upstreams.upsert",
        ]) {
            let req = JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: serde_json::json!(1),
                method: method.into(),
                params: serde_json::json!({}),
            };
            let resp = dispatch_portal("ses-1", &req, &state).await;
            let err = resp.error.expect("control-plane method must be rejected");
            assert_eq!(err.code, -32601, "expected -32601 for {method}");
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
