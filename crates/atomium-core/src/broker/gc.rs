use super::*;

impl WorkspaceBroker {
    /// Retried by the daemon maintenance clock and after export completion.
    pub fn collect_storage(&self) -> Result<u32, BrokerError> {
        self.prune_invalidated_candidates(None)?;
        self.reap_orphan_staging()
    }

    pub(super) fn collect_after_commit(&self, workspace: Option<&str>) {
        // A durable write has already succeeded. Collection failures must remain
        // visible and retryable without changing that operation's outcome.
        if self
            .prune_invalidated_candidates(workspace)
            .and_then(|()| self.reap_orphan_staging())
            .is_err()
        {
            eprintln!("broker_storage_collection_failed");
        }
    }

    pub(super) fn prune_invalidated_candidates(
        &self,
        workspace: Option<&str>,
    ) -> Result<(), BrokerError> {
        let _files = match self.candidate_files.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(()),
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("candidate files lock poisoned"),
        };
        let pending = self
            .pending_exports
            .lock()
            .expect("pending export lock poisoned");
        let conn = SecureSqliteConnection::open(&self.db_path)
            .map_err(|error| BrokerError::Storage(error.to_string()))?;
        let mut query = conn.prepare(
            "SELECT candidate_id, workspace_id, frozen_dir FROM (
                SELECT c.candidate_id, c.workspace_id,
                    json_extract(c.snapshot_json,'$.frozen_dir') AS frozen_dir,
                    ROW_NUMBER() OVER (PARTITION BY c.workspace_id ORDER BY c.created_at_ms DESC,c.candidate_id DESC) AS ordinal
                FROM candidate_snapshots c
                WHERE c.status='invalidated' AND (?1 IS NULL OR c.workspace_id=?1)
                  AND NOT EXISTS(SELECT 1 FROM export_receipts r WHERE r.candidate_id=c.candidate_id)
            ) WHERE ordinal > 5"
        ).map_err(|error| BrokerError::Storage(error.to_string()))?;
        let mut rows = query
            .query([workspace])
            .map_err(|error| BrokerError::Storage(error.to_string()))?;
        while let Some(row) = rows
            .next()
            .map_err(|error| BrokerError::Storage(error.to_string()))?
        {
            let candidate_id: String = row
                .get(0)
                .map_err(|error| BrokerError::Storage(error.to_string()))?;
            let workspace_id: String = row
                .get(1)
                .map_err(|error| BrokerError::Storage(error.to_string()))?;
            let frozen_dir: String = row
                .get(2)
                .map_err(|error| BrokerError::Storage(error.to_string()))?;
            if pending.contains_key(&workspace_id) {
                continue;
            }
            let Some(id) = candidate_id.strip_prefix("cand-") else {
                continue;
            };
            if uuid::Uuid::parse_str(id).is_err() {
                continue;
            }
            // Legacy rows can contain absolute paths. Only the two controller
            // layouts for this exact candidate identity authorize any deletion.
            let frozen = fd::absolute(&crate::private_paths::expand_path(&frozen_dir))?;
            let roots = [
                self.broker_dir.join("candidates"),
                self.stream_root()?.join("candidates"),
            ];
            let Some(root_path) = roots
                .iter()
                .find(|root| root.join(&candidate_id).join("snapshot") == frozen)
            else {
                continue;
            };
            let relative = root_path
                .strip_prefix(&self.broker_dir)
                .expect("candidate root");
            let Some(root) = self
                .broker_root
                .parent(&format!("{}/leaf", relative.display()), false)?
            else {
                continue;
            };
            let Some(stat) = root.stat(&candidate_id)? else {
                continue;
            };
            if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return Err(BrokerError::InvalidDirectory(
                    "candidate directory replaced".into(),
                ));
            }
            let tree = root.child(&candidate_id)?;
            let meta = tree.0.metadata()?;
            if !fd::same_stat(&stat, &tree.0)?
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o777 != 0o700
            {
                return Err(BrokerError::InvalidDirectory(
                    "untrusted candidate directory".into(),
                ));
            }
            root.remove_tree(&candidate_id)?;
            root.0.sync_all()?;
        }
        Ok(())
    }
}
