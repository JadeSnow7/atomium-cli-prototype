//! Filesystem operations below a directory capability. A lookup never supplies
//! a multi-component name to the kernel.
use super::*;
use std::ffi::{CStr, CString};
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

type R<T> = Result<T, BrokerError>;
const FLAGS: i32 = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(super) struct Id(u64, u64);

pub(super) fn id(f: &File) -> R<Id> {
    let m = f.metadata()?;
    Ok(Id(m.dev(), m.ino()))
}

fn component(name: &str) -> R<CString> {
    if name.is_empty() || name.contains('/') || name == ".." || name == "." {
        return Err(BrokerError::PathTraversalRejected(name.into()));
    }
    CString::new(name).map_err(|_| BrokerError::PathTraversalRejected(name.into()))
}

fn cvt(ret: i32) -> io::Result<i32> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

pub(super) struct Dir(pub File);

pub(super) fn absolute(path: &Path) -> R<PathBuf> {
    let path = std::path::absolute(path)?;
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(BrokerError::PathTraversalRejected(
            "parent segment in root".into(),
        ));
    }
    // Darwin provides these fixed system aliases. Expand only the system prefix;
    // canonicalizing the supplied path would silently accept workspace symlinks.
    #[cfg(target_os = "macos")]
    for name in ["/tmp", "/var", "/etc"] {
        if let Ok(tail) = path.strip_prefix(name) {
            return Ok(Path::new("/private").join(&name[1..]).join(tail));
        }
    }
    Ok(path)
}

impl Dir {
    pub fn root(path: &Path) -> R<Self> {
        Self::open_root(path, false)
    }

    /// Walk physical parents from the pinned directory, including the starting inode.
    pub fn has_ancestor(&self, ancestor: Id) -> R<bool> {
        let mut dir = self.0.try_clone()?;
        let mut current = id(&dir)?;
        loop {
            if current == ancestor {
                return Ok(true);
            }
            let raw = cvt(unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    c"..".as_ptr(),
                    FLAGS | libc::O_RDONLY | libc::O_DIRECTORY,
                )
            })?;
            dir = unsafe { File::from_raw_fd(raw) };
            let parent = id(&dir)?;
            if parent == current {
                return Ok(false);
            }
            current = parent;
        }
    }

    pub fn workspace(path: &Path) -> R<Self> {
        Self::root(path).map_err(|error| match error {
            BrokerError::Io(e) if e.kind() == io::ErrorKind::NotFound => {
                BrokerError::InvalidDirectory("workspace directory is missing".into())
            }
            other => other,
        })
    }

    pub fn ensure(path: &Path) -> R<Self> {
        Self::open_root(path, true)
    }

    fn open_root(path: &Path, create: bool) -> R<Self> {
        let abs = absolute(path)?;
        let mut current = Self(File::open("/")?);
        for part in abs.strip_prefix("/").unwrap().iter() {
            let name = part
                .to_str()
                .ok_or_else(|| BrokerError::InvalidDirectory("non-UTF8 root".into()))?;
            current = match current.child(name) {
                Err(BrokerError::Io(e)) if create && e.kind() == io::ErrorKind::NotFound => {
                    match current.mkdir(name) {
                        Err(BrokerError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => {
                            current.child(name)?
                        }
                        result => result?,
                    }
                }
                result => result?,
            };
        }
        Ok(current)
    }

    fn open(&self, name: &str, flags: i32) -> R<File> {
        let c = component(name)?;
        let ret = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                FLAGS | flags,
                0o600 as libc::c_int,
            )
        };
        match cvt(ret) {
            Ok(fd) => Ok(unsafe { File::from_raw_fd(fd) }),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                Err(BrokerError::SymlinkRejected(name.into()))
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                if self
                    .stat(name)?
                    .is_some_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFLNK)
                {
                    Err(BrokerError::SymlinkRejected(name.into()))
                } else {
                    Err(BrokerError::InvalidDirectory(name.into()))
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn child(&self, name: &str) -> R<Self> {
        let f = self.open(name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        if !f.metadata()?.is_dir() {
            return Err(BrokerError::InvalidDirectory(name.into()));
        }
        Ok(Self(f))
    }

    pub fn stat(&self, name: &str) -> R<Option<libc::stat>> {
        let c = component(name)?;
        let mut s = MaybeUninit::uninit();
        let ret = unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                s.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        match cvt(ret) {
            Ok(_) => Ok(Some(unsafe { s.assume_init() })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn names(&self) -> R<Vec<String>> {
        // dup would share a directory offset with the anchor. Open a fresh
        // description for every enumeration, including repeated preflights.
        let fd = cvt(unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                c".".as_ptr(),
                FLAGS | libc::O_DIRECTORY | libc::O_RDONLY,
            )
        })?;
        let dir = unsafe { libc::fdopendir(fd) };
        if dir.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(err.into());
        }
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
        let stream = Stream(dir);
        let mut names = Vec::new();
        loop {
            #[cfg(target_os = "macos")]
            let errno = unsafe { libc::__error() };
            #[cfg(target_os = "linux")]
            let errno = unsafe { libc::__errno_location() };
            unsafe {
                *errno = 0;
            }
            let ent = unsafe { libc::readdir(stream.0) };
            if ent.is_null() {
                if unsafe { *errno } != 0 {
                    return Err(io::Error::last_os_error().into());
                }
                break;
            }
            let raw = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            let name = raw.to_str().map_err(|_| {
                BrokerError::PathTraversalRejected("non-UTF8 directory entry".into())
            })?;
            if name != "." && name != ".." {
                names.push(name.to_owned());
            }
            if names.len() > (MAX_WORKSPACE_IMPORT_FILES + MAX_WORKSPACE_IMPORT_DIRS) as usize {
                return Err(BrokerError::LimitExceeded("directory entry count".into()));
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn exact(&self, name: &str) -> R<()> {
        let key = names::key(name);
        let mut exact = false;
        for actual in self.names()? {
            if actual == name {
                exact = true;
            } else if names::key(&actual) == key {
                return Err(BrokerError::CaseFoldCollision(name.into()));
            }
        }
        // Covers additional equivalences implemented by the target filesystem.
        if !exact && self.stat(name)?.is_some() {
            return Err(BrokerError::CaseFoldCollision(name.into()));
        }
        Ok(())
    }

    pub fn mkdir(&self, name: &str) -> R<Self> {
        let c = component(name)?;
        cvt(unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), 0o700) })?;
        self.0.sync_all()?;
        self.child(name)
    }

    pub fn parent(&self, rel: &str, create: bool) -> R<Option<Self>> {
        let mut dir = Self(self.0.try_clone()?);
        for part in rel.split('/').take(rel.split('/').count() - 1) {
            dir.exact(part)?;
            match dir.stat(part)? {
                None if create => dir = dir.mkdir(part)?,
                None => return Ok(None),
                Some(_) => dir = dir.child(part)?,
            }
        }
        Ok(Some(dir))
    }

    pub fn regular(&self, name: &str) -> R<File> {
        let f = self.open(name, libc::O_RDONLY)?;
        let m = f.metadata()?;
        if !m.is_file() || m.nlink() != 1 {
            return Err(BrokerError::SpecialFileRejected(name.into()));
        }
        Ok(f)
    }

    /// A crashed journal publisher may have left a partial temporary file.
    /// Validate its inode before truncating it in the controller-owned directory.
    pub fn journal_temp(&self) -> R<File> {
        let f = self.open("journal.json.tmp", libc::O_CREAT | libc::O_WRONLY)?;
        let meta = f.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(BrokerError::SpecialFileRejected("journal.json.tmp".into()));
        }
        f.set_len(0)?;
        Ok(f)
    }

    pub fn create(&self, name: &str) -> R<File> {
        self.open(name, libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY)
    }

    pub fn remove_tree(&self, name: &str) -> R<()> {
        let Some(stat) = self.stat(name)? else {
            return Ok(());
        };
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return self.unlink(name);
        }
        let dir = self.child(name)?;
        if !same_stat(&stat, &dir.0)? {
            return Err(BrokerError::InvalidDirectory(name.into()));
        }
        for child in dir.names()? {
            dir.remove_tree(&child)?;
        }
        let c = component(name)?;
        cvt(unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) })?;
        Ok(())
    }

    pub fn rename(&self, from: &str, to: &str) -> R<()> {
        let (from, to) = (component(from)?, component(to)?);
        let fd = self.0.as_raw_fd();
        cvt(unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) })?;
        self.0.sync_all()?;
        Ok(())
    }

    pub fn unlink_inode(&self, name: &str, expected: Id) -> R<()> {
        let pinned = self.regular(name)?;
        if id(&pinned)? != expected {
            return Err(BrokerError::ExportInconsistent(
                "staged inode changed".into(),
            ));
        }
        self.unlink(name)?;
        if pinned.metadata()?.nlink() != 0 {
            return Err(BrokerError::ExportInconsistent(
                "removed entry identity changed".into(),
            ));
        }
        Ok(())
    }

    pub fn unlink(&self, name: &str) -> R<()> {
        let c = component(name)?;
        cvt(unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), 0) })?;
        self.0.sync_all()?;
        Ok(())
    }
}

pub(super) fn bytes(f: &File, limit: u64) -> R<Vec<u8>> {
    let before = f.metadata()?;
    if before.len() > limit {
        return Err(BrokerError::LimitExceeded(
            "file exceeds remaining read budget".into(),
        ));
    }
    let data = bounded_read(f, limit)?;
    let after = f.metadata()?;
    if after.nlink() != 1
        || after.len() != data.len() as u64
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err(BrokerError::InvalidDirectory(
            "file changed while reading".into(),
        ));
    }
    Ok(data)
}

pub(super) fn bounded_read(mut reader: impl Read, limit: u64) -> R<Vec<u8>> {
    let mut data = Vec::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let left = limit - data.len() as u64;
        let chunk = (buffer.len() as u64).min(left.saturating_add(1)) as usize;
        let n = match reader.read(&mut buffer[..chunk]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if n == 0 {
            return Ok(data);
        }
        if n as u64 > left {
            return Err(BrokerError::LimitExceeded(
                "file grew beyond remaining read budget".into(),
            ));
        }
        data.extend_from_slice(&buffer[..n]);
    }
}

pub(super) fn stat_id(stat: &libc::stat) -> Id {
    #[cfg(target_os = "macos")]
    let dev = stat.st_dev as u64;
    #[cfg(target_os = "linux")]
    let dev = stat.st_dev;
    Id(dev, stat.st_ino)
}

pub(super) fn same_stat(stat: &libc::stat, f: &File) -> R<bool> {
    let meta = f.metadata()?;
    #[cfg(target_os = "macos")]
    let dev = stat.st_dev as u64;
    #[cfg(target_os = "linux")]
    let dev = stat.st_dev;
    Ok(dev == meta.dev() && stat.st_ino == meta.ino())
}

impl Dir {
    /// Swap keeps the displaced inode available for identity checks and rollback.
    /// Exclusive rename fails if a concurrent writer created the destination.
    pub fn move_entry(&self, from: &str, to: &str, swap: bool) -> R<()> {
        let (from, to) = (component(from)?, component(to)?);
        let fd = self.0.as_raw_fd();
        #[cfg(target_os = "macos")]
        let ret = unsafe {
            libc::renameatx_np(
                fd,
                from.as_ptr(),
                fd,
                to.as_ptr(),
                if swap {
                    libc::RENAME_SWAP
                } else {
                    libc::RENAME_EXCL
                },
            )
        };
        #[cfg(target_os = "linux")]
        let ret = unsafe {
            libc::renameat2(
                fd,
                from.as_ptr(),
                fd,
                to.as_ptr(),
                if swap {
                    libc::RENAME_EXCHANGE
                } else {
                    libc::RENAME_NOREPLACE
                },
            )
        };
        cvt(ret)?;
        self.0.sync_all()?;
        Ok(())
    }
}
