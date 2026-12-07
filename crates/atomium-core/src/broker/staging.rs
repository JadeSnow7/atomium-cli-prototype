use super::*;
use std::os::fd::AsRawFd;

pub(super) fn flock(file: &File, flags: libc::c_int) -> Result<bool, BrokerError> {
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), flags) } == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock if flags & libc::LOCK_NB != 0 => return Ok(false),
            _ => return Err(error.into()),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct LeaseRecord {
    owner: Option<String>,
    tree: fd::Id,
}

pub(super) struct Lease {
    parent: fd::Dir,
    marker: String,
    _file: File,
    marker_id: fd::Id,
    tree: fd::Id,
    pub(super) published: bool,
}

impl Lease {
    pub fn create(path: &Path, name: &str, owner: Option<&str>) -> Result<Self, BrokerError> {
        let parent = fd::Dir::ensure(path)?;
        // The inventory also locks the parent, so it cannot observe a marker
        // before its creator has locked it and recorded the tree identity.
        flock(&parent.0, libc::LOCK_EX)?;
        let marker = format!(".lease-{name}");
        let mut file = parent.create(&marker)?;
        flock(&file, libc::LOCK_EX)?;
        let marker_id = fd::id(&file)?;
        let directory = match parent.mkdir(name) {
            Ok(directory) => directory,
            Err(error) => {
                parent.unlink(&marker)?;
                return Err(error);
            }
        };
        let tree = fd::id(&directory.0)?;
        if let Err(error) = (|| -> Result<(), BrokerError> {
            serde_json::to_writer(
                &mut file,
                &LeaseRecord {
                    owner: owner.map(str::to_owned),
                    tree,
                },
            )
            .map_err(|error| BrokerError::Storage(error.to_string()))?;
            file.sync_all()?;
            Ok(())
        })() {
            if parent
                .stat(name)?
                .is_some_and(|stat| fd::stat_id(&stat) == tree)
            {
                parent.remove_tree(name)?;
            }
            parent.unlink(&marker)?;
            return Err(error);
        }
        flock(&parent.0, libc::LOCK_UN)?;
        Ok(Self {
            parent,
            marker,
            _file: file,
            marker_id,
            tree,
            published: false,
        })
    }

    pub fn identities(&self) -> [fd::Id; 2] {
        [self.tree, self.marker_id]
    }

    pub fn remove_tree(&self, path: &Path) -> Result<(), BrokerError> {
        let name = path
            .file_name()
            .and_then(|part| part.to_str())
            .expect("staging leaf");
        if self.parent.stat(name)?.is_none() {
            return Ok(());
        }
        let dir = self.parent.child(name)?;
        if fd::id(&dir.0)? != self.tree {
            return Err(BrokerError::InvalidDirectory(
                "staging identity changed".into(),
            ));
        }
        self.parent.remove_tree(name)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        if self
            .parent
            .unlink_inode(&self.marker, self.marker_id)
            .is_err()
        {
            eprintln!("broker_staging_lease_cleanup_failed");
        }
    }
}

impl WorkspaceBroker {
    pub fn lease_workspace(&self, workspace: &WorkspaceSnapshot) -> Result<File, BrokerError> {
        let parent = Path::new(&workspace.baseline_dir)
            .parent()
            .ok_or_else(|| BrokerError::InvalidDirectory("workspace generation parent".into()))?;
        let root = fd::Dir::root(parent)?;
        flock(&root.0, libc::LOCK_SH)?;
        Ok(root.0)
    }

    /// Only new leases with a recorded inode can prove that an operation died.
    /// Old unmarked trees and any currently locked operation are left in place.
    pub fn reap_orphan_staging(&self) -> Result<u32, BrokerError> {
        let _files = match self.candidate_files.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(0),
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("candidate files lock poisoned"),
        };
        let pending = self
            .pending_exports
            .lock()
            .expect("pending export lock poisoned");
        let connection = SecureSqliteConnection::open(&self.db_path)
            .map_err(|error| BrokerError::Storage(error.to_string()))?;
        let mut roots = vec![
            PathBuf::from("workspaces"),
            PathBuf::from("candidates"),
            self.stream_root()?
                .strip_prefix(&self.broker_dir)
                .expect("stream root")
                .join("streams"),
            self.stream_root()?
                .strip_prefix(&self.broker_dir)
                .expect("stream root")
                .join("candidates"),
        ];
        if let Some(root) = self.broker_root.parent("workspaces/leaf", false)? {
            for name in root.names()? {
                if root
                    .stat(&name)?
                    .is_some_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
                {
                    roots.push(PathBuf::from("workspaces").join(name));
                }
            }
        }
        let mut count = 0;
        let mut active_version = None;
        let mut active_generations = BTreeSet::new();
        for relative in roots {
            let root = match self
                .broker_root
                .parent(&format!("{}/leaf", relative.display()), false)
            {
                Ok(Some(root)) => root,
                Ok(None) => continue,
                Err(BrokerError::CaseFoldCollision(_))
                    if relative.parent() == Some(Path::new("workspaces")) =>
                {
                    continue
                }
                Err(error) => return Err(error),
            };
            if !flock(&root.0, libc::LOCK_EX | libc::LOCK_NB)? {
                continue;
            }
            let result: Result<u32, BrokerError> = (|| {
                let mut removed = 0;
                for marker in root.names()? {
                    let Some(name) = marker.strip_prefix(".lease-") else {
                        continue;
                    };
                    let id = name
                        .strip_prefix(".staging-")
                        .or_else(|| name.strip_prefix("cand-"))
                        .unwrap_or(name);
                    if uuid::Uuid::parse_str(id).is_err() {
                        continue;
                    }
                    let file = match root.regular(&marker) {
                        Ok(file) => file,
                        Err(BrokerError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                            continue
                        }
                        Err(BrokerError::SpecialFileRejected(_))
                            if root.stat(&marker)?.is_none() =>
                        {
                            continue
                        }
                        Err(error) => return Err(error),
                    };
                    let meta = file.metadata()?;
                    if meta.uid() != unsafe { libc::geteuid() }
                        || meta.mode() & 0o777 != 0o600
                        || meta.len() > 256
                    {
                        continue;
                    }
                    if !flock(&file, libc::LOCK_EX | libc::LOCK_NB)?
                        || file.metadata()?.nlink() == 0
                    {
                        continue;
                    }
                    let record: LeaseRecord =
                        match serde_json::from_slice(&fd::bounded_read(&file, 256)?) {
                            Ok(identity) => identity,
                            Err(_) => continue,
                        };
                    if record.owner.as_deref() != Some(&self.gc_owner) {
                        continue;
                    }
                    if name.starts_with("cand-") && connection.query_row(
                        "SELECT EXISTS(SELECT 1 FROM candidate_snapshots WHERE candidate_id=?1)", [name], |row| row.get::<_, bool>(0),
                    ).map_err(|error| BrokerError::Storage(error.to_string()))? { continue; }
                    if root.stat(name)?.is_some() {
                        let dir = root.child(name)?;
                        let meta = dir.0.metadata()?;
                        if fd::id(&dir.0)? != record.tree
                            || meta.uid() != unsafe { libc::geteuid() }
                            || meta.mode() & 0o777 != 0o700
                        {
                            continue;
                        }
                        // Check after claiming the marker. A concurrent import can commit
                        // and release its lease between enumeration and this lock.
                        let version: i64 = connection
                            .query_row("PRAGMA data_version", [], |row| row.get(0))
                            .map_err(|e| BrokerError::Storage(e.to_string()))?;
                        if active_version != Some(version) {
                            active_generations = active_generation_ids(&connection)?;
                            active_version = Some(version);
                        }
                        if active_generations.contains(&record.tree)
                            || relative
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|workspace| {
                                    pending
                                        .keys()
                                        .any(|key| key.eq_ignore_ascii_case(workspace))
                                })
                            || !flock(&dir.0, libc::LOCK_EX | libc::LOCK_NB)?
                        {
                            continue;
                        }
                        root.remove_tree(name)?;
                        removed += 1;
                    }
                    root.unlink_inode(&marker, fd::id(&file)?)?;
                }
                Ok(removed)
            })();
            flock(&root.0, libc::LOCK_UN)?;
            count += result?;
        }
        Ok(count)
    }
}

fn active_generation_ids(
    connection: &rusqlite::Connection,
) -> Result<BTreeSet<fd::Id>, BrokerError> {
    let mut query = connection.prepare(
        "SELECT workspace_id, json_extract(snapshot_json,'$.baseline_dir') FROM workspace_snapshots",
    ).map_err(|e| BrokerError::Storage(e.to_string()))?;
    let rows = query
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|e| BrokerError::Storage(e.to_string()))?;
    let mut ids = BTreeSet::new();
    for row in rows {
        let (workspace, baseline) = row.map_err(|e| BrokerError::Storage(e.to_string()))?;
        let baseline = crate::private_paths::expand_path(&baseline);
        let path = Path::new(&baseline)
            .parent()
            .ok_or(BrokerError::InvalidDirectory(workspace))?;
        match fd::Dir::root(path) {
            Ok(dir) => {
                ids.insert(fd::id(&dir.0)?);
            }
            Err(BrokerError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(ids)
}
