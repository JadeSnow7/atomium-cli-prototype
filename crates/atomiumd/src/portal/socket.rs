use crate::rpc::RpcErr;
use atomium_runtime::PortalPolicy;
use rand::RngCore;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{symlink, DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::net::UnixListener;

const SHIMS: [&str; 3] = ["open", "xdg-open", "atomium-portal-open"];

pub(super) fn setup_error(kind: &'static str) -> RpcErr {
    (
        -32003,
        kind.into(),
        Some(serde_json::json!({ "kind": kind })),
    )
}

pub(crate) fn portal_parent(runs: &Path) -> Result<PathBuf, RpcErr> {
    let root = fs::canonicalize(runs).map_err(|_| setup_error("portal_dir_insecure"))?;
    let parent = root.join("p");
    if parent.join("000000000000.s").as_os_str().len() > 103 {
        return Err(setup_error("portal_path_too_long"));
    }
    match check_dir(&parent) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(setup_error("portal_dir_insecure")),
    }
    Ok(parent)
}

fn check_dir(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "insecure portal directory",
        ));
    }
    Ok(())
}

fn private_dir(path: &Path) -> io::Result<()> {
    match check_dir(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            match fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
            check_dir(path)
        }
        result => result,
    }
}

pub(crate) fn cleanup_stale_sockets(runs: &Path) -> io::Result<()> {
    let parent = runs.join("p");
    match check_dir(&parent) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        result => result?,
    }
    for entry in fs::read_dir(&parent)? {
        let entry = entry?;
        if entry
            .path()
            .extension()
            .is_none_or(|extension| extension != "s")
        {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.file_type().is_socket()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o7777 != 0o600
        {
            tracing::warn!("leaving an unsafe stale portal entry untouched");
            continue;
        }
        fs::remove_file(entry.path())?;
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct Shim {
    directory: PathBuf,
    executable: PathBuf,
}

impl Shim {
    pub(crate) fn install(runs: &Path, binary: &Path) -> io::Result<Self> {
        let executable = fs::canonicalize(binary)?;
        let meta = fs::metadata(&executable)?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "invalid portal binary",
            ));
        }
        let directory = fs::canonicalize(runs)?.join("shim");
        private_dir(&directory)?;
        for child in fs::read_dir(&directory)? {
            let child = child?;
            let path = child.path();
            if !SHIMS.iter().any(|name| child.file_name() == *name)
                || !child.file_type()?.is_symlink()
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "insecure shim entry",
                ));
            }
            let target = fs::read_link(&path)?;
            let valid_target = target == executable
                || (target.is_absolute()
                    && target
                        .file_name()
                        .is_some_and(|name| name == "atomium-portal")
                    && match fs::metadata(&target) {
                        Err(error) if error.kind() == ErrorKind::NotFound => true,
                        Ok(meta) => {
                            meta.is_file()
                                && (meta.uid() == unsafe { libc::geteuid() } || meta.uid() == 0)
                                && meta.mode() & 0o022 == 0
                                && meta.mode() & 0o111 != 0
                        }
                        Err(_) => false,
                    });
            if !valid_target {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "insecure shim entry",
                ));
            }
        }
        for name in SHIMS {
            let temporary = directory.join(format!(".{}-{}", name, uuid::Uuid::now_v7()));
            symlink(&executable, &temporary)?;
            if let Err(error) = fs::rename(&temporary, directory.join(name)) {
                fs::remove_file(temporary)?;
                return Err(error);
            }
        }
        Ok(Self {
            directory,
            executable,
        })
    }

    pub(crate) fn policy(&self, runs: &Path) -> Result<PortalPolicy, RpcErr> {
        let parent = portal_parent(runs)?;
        match check_dir(&parent) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(setup_error("portal_dir_insecure")),
        }
        let mut bytes = [0; 6];
        rand::thread_rng().fill_bytes(&mut bytes);
        let mut executables = vec![self.directory.clone(), self.executable.clone()];
        executables.extend(SHIMS.map(|name| self.directory.join(name)));
        Ok(PortalPolicy {
            socket: parent.join(format!("{}.s", hex::encode(bytes))),
            executables,
        })
    }

    pub(crate) fn inject(&self, socket: &Path, env: &mut Vec<(String, String)>) {
        env.extend([
            (
                "ATOMIUM_PORTAL_SOCKET".into(),
                socket.to_string_lossy().into_owned(),
            ),
            (
                "BROWSER".into(),
                self.directory.join(SHIMS[2]).to_string_lossy().into_owned(),
            ),
            (
                "PATH".into(),
                format!(
                    "{}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
                    self.directory.display()
                ),
            ),
        ]);
    }
}

pub(super) struct SocketNode {
    path: PathBuf,
    identity: (u64, u64),
}

impl SocketNode {
    pub(super) fn bind(path: &Path) -> Result<(UnixListener, Self), RpcErr> {
        let insecure = || setup_error("portal_dir_insecure");
        private_dir(path.parent().expect("portal parent")).map_err(|_| insecure())?;
        if !matches!(fs::symlink_metadata(path), Err(err) if err.kind() == ErrorKind::NotFound) {
            return Err(insecure());
        }
        let listener = UnixListener::bind(path).map_err(|_| insecure())?;
        let meta = fs::symlink_metadata(path).map_err(|_| insecure())?;
        if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::geteuid() } {
            return Err(insecure());
        }
        let guard = Self {
            path: path.into(),
            identity: (meta.dev(), meta.ino()),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| insecure())?;
        Ok((listener, guard))
    }
}

impl Drop for SocketNode {
    fn drop(&mut self) {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if (meta.dev(), meta.ino()) == self.identity => {
                if fs::remove_file(&self.path).is_err() {
                    tracing::warn!("portal socket cleanup failed");
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            _ => tracing::warn!("portal socket cleanup skipped after identity changed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[test]
    fn shim_updates_old_binary_and_rejects_files() {
        let root = std::env::temp_dir().join(format!("ps-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&root).unwrap();
        let old = root.as_path().join("old");
        let current = root.as_path().join("current");
        fs::create_dir(&old).unwrap();
        fs::create_dir(&current).unwrap();
        for directory in [&old, &current] {
            fs::write(directory.join("atomium-portal"), b"binary").unwrap();
            fs::set_permissions(
                directory.join("atomium-portal"),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        Shim::install(root.as_path(), &old.join("atomium-portal")).unwrap();
        fs::remove_file(old.join("atomium-portal")).unwrap();
        Shim::install(root.as_path(), &current.join("atomium-portal")).unwrap();
        for name in SHIMS {
            assert_eq!(
                fs::read_link(root.as_path().join("shim").join(name)).unwrap(),
                fs::canonicalize(current.join("atomium-portal")).unwrap()
            );
        }
        let entry = root.as_path().join("shim/open");
        fs::remove_file(&entry).unwrap();
        fs::write(&entry, b"untrusted").unwrap();
        let error = Shim::install(root.as_path(), &current.join("atomium-portal")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn crash_recovery_removes_only_secure_socket_nodes() {
        let root = std::env::temp_dir().join(format!("ps-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&root).unwrap();
        let socket = root.as_path().join("p/test.s");
        let (listener, node) = SocketNode::bind(&socket).unwrap();
        std::mem::forget(node);
        drop(listener);
        cleanup_stale_sockets(root.as_path()).unwrap();
        assert!(!socket.exists());
        symlink("absent", &socket).unwrap();
        cleanup_stale_sockets(root.as_path()).unwrap();
        assert!(fs::symlink_metadata(socket)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn path_budget_and_no_clobber() {
        let base = std::env::temp_dir().join(format!(
            "ps-{}",
            &uuid::Uuid::now_v7().simple().to_string()[20..]
        ));
        fs::create_dir(&base).unwrap();
        let base = fs::canonicalize(base).unwrap();
        let padding = 103 - base.as_os_str().len() - "/a/p/000000000000.s".len() + 1;
        let at_limit = base.join("a".repeat(padding));
        let over_limit = base.join("b".repeat(padding + 1));
        fs::create_dir(&at_limit).unwrap();
        fs::create_dir(&over_limit).unwrap();
        assert_eq!(
            portal_parent(&over_limit).unwrap_err().1,
            "portal_path_too_long"
        );
        assert!(!over_limit.join("p").exists());
        let parent = portal_parent(&at_limit).unwrap();
        let path = parent.join("000000000000.s");
        assert_eq!(path.as_os_str().len(), 103);
        let (listener, node) = SocketNode::bind(&path).unwrap();
        assert!(UnixStream::connect(&path).await.is_ok());
        assert!(SocketNode::bind(&path).is_err());
        assert!(UnixStream::connect(&path).await.is_ok());

        fs::remove_file(&path).unwrap();
        fs::write(&path, "regular file").unwrap();
        drop(node);
        assert!(SocketNode::bind(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"regular file");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(SocketNode::bind(&path).is_err());
        assert!(path.is_dir());
        fs::remove_dir(&path).unwrap();
        symlink(&at_limit, &path).unwrap();
        assert!(SocketNode::bind(&path).is_err());
        assert_eq!(fs::read_link(&path).unwrap(), at_limit);
        fs::remove_file(&path).unwrap();
        drop(listener);

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(SocketNode::bind(&path).is_err());
        assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o755);
        fs::remove_dir(&parent).unwrap();
        symlink(&over_limit, &parent).unwrap();
        assert!(SocketNode::bind(&path).is_err());
        assert_eq!(fs::read_link(&parent).unwrap(), over_limit);
        fs::remove_dir_all(base).unwrap();
    }
}
