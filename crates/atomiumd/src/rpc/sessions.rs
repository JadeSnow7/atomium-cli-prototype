use anyhow::Result;
use atomium_protocol::{RunCancelRequest, RunRecord, RunStartRequest, TaskStatus};
use std::sync::Arc;

use crate::session_engine;
use crate::state::DaemonState;

pub(crate) async fn handle_runs_start(
    state: &Arc<DaemonState>,
    req: RunStartRequest,
) -> std::result::Result<RunRecord, crate::rpc::RpcErr> {
    session_engine::handle_runs_start(state, req).await
}

pub(crate) fn handle_runs_list(state: &DaemonState) -> Result<Vec<RunRecord>> {
    let mut records = state.runs.list()?;
    let pending = state
        .panic_cleanup
        .lock()
        .expect("panic cleanup memory poisoned");
    for record in &mut records {
        if state
            .l3
            .get(&record.run_id)
            .is_some_and(|vm| vm.quarantined())
        {
            *record = pending_finalization(record);
        } else if let Some((overlay, _)) = pending.get(&record.run_id) {
            *record = pending_finalization(overlay);
        }
    }
    Ok(records)
}

pub(crate) fn handle_runs_get(
    state: &DaemonState,
    run_id: &str,
) -> std::result::Result<RunRecord, (i32, String)> {
    if let Some((record, _)) = state
        .panic_cleanup
        .lock()
        .expect("panic cleanup memory poisoned")
        .get(run_id)
    {
        return Ok(pending_finalization(record));
    }
    state
        .runs
        .get(run_id)
        .map(|record| {
            record.map(|r| {
                if state.l3.get(run_id).is_some_and(|vm| vm.quarantined()) {
                    pending_finalization(&r)
                } else {
                    r
                }
            })
        })
        .map_err(|e| (-32000, e.to_string()))?
        .ok_or_else(|| (-32004, format!("run_id not found: {run_id}")))
}

fn pending_finalization(record: &RunRecord) -> RunRecord {
    let mut record = record.clone();
    record.status = TaskStatus::CleanupUnverified;
    record.cleanup_verified = false;
    record
}

pub(crate) async fn handle_runs_cancel(
    state: &Arc<DaemonState>,
    req: RunCancelRequest,
) -> std::result::Result<RunRecord, (i32, String)> {
    session_engine::handle_runs_cancel(state, req).await
}
