use super::*;
use rusqlite::OptionalExtension;
use std::os::fd::AsRawFd;

fn lock(file: &File, nonblocking: bool) -> Result<bool, BrokerError> {
    let flags = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
    if unsafe { libc::flock(file.as_raw_fd(), flags) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if nonblocking && error.kind() == std::io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error.into())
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
    file: File,
    tree: fd::Id,
    pub(super) published: bool,
}

impl Lease {
    pub fn create(path: &Path, name: &str, owner: Option<&str>) -> Result<Self, BrokerError> {
        let parent = fd::Dir::ensure(path)?;
        // The inventory also locks the parent, so it cannot observe a marker
        // before its creator has locked it and recorded the tree identity.
        lock(&parent.0, false)?;
        let marker = format!(".lease-{name}");
        let mut file = parent.create(&marker)?;
        lock(&file, false)?;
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
        if unsafe { libc::flock(parent.0.as_raw_fd(), libc::LOCK_UN) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self {
            parent,
            marker,
            file,
            tree,
            published: false,
        })
    }

    pub fn identities(&self) -> Result<[fd::Id; 2], BrokerError> {
        Ok([self.tree, fd::id(&self.file)?])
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
            .unlink_inode(&self.marker, fd::id(&self.file).expect("lease metadata"))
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
        if unsafe { libc::flock(root.0.as_raw_fd(), libc::LOCK_SH) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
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
        for relative in roots {
            let root = match self
                .broker_root
                .parent(&format!("{}/leaf", relative.display()), false)?
            {
                Some(root) => root,
                None => continue,
            };
            if !lock(&root.0, true)? {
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
                    let file = root.regular(&marker)?;
                    let meta = file.metadata()?;
                    if meta.uid() != unsafe { libc::geteuid() }
                        || meta.mode() & 0o777 != 0o600
                        || meta.len() > 256
                    {
                        continue;
                    }
                    if !lock(&file, true)? {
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
                        let path = self.broker_dir.join(&relative).join(name);
                        let workspace_id = relative
                            .strip_prefix("workspaces")
                            .ok()
                            .filter(|tail| tail.components().count() == 1)
                            .and_then(|tail| tail.file_name())
                            .and_then(|name| name.to_str());
                        let current = if let Some(workspace_id) = workspace_id {
                            let baseline: Option<String> = connection.query_row(
                                "SELECT json_extract(snapshot_json,'$.baseline_dir') FROM workspace_snapshots WHERE workspace_id=?1",
                                [workspace_id], |row| row.get(0),
                            ).optional().map_err(|error| BrokerError::Storage(error.to_string()))?;
                            match baseline {
                                Some(baseline) => {
                                    fd::absolute(&crate::private_paths::expand_path(&baseline))?
                                        == path.join("baseline")
                                }
                                None => false,
                            }
                        } else {
                            false
                        };
                        if current
                            || relative
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|workspace| pending.contains_key(workspace))
                            || !lock(&dir.0, true)?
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
            if unsafe { libc::flock(root.0.as_raw_fd(), libc::LOCK_UN) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            count += result?;
        }
        Ok(count)
    }
}
