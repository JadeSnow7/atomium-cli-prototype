//! Stage trusted boot artifacts from one verified open file description.
//! The staging parent belongs exclusively to the daemon for the entire VM lease.
use crate::invalid;
// This version selects ARM SHA instructions at runtime on Apple Silicon.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use artifact_sha2::{Digest, Sha256};
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr},
    fs::{File, OpenOptions, Permissions},
    io::{self, Read, Seek, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
};

fn check_file(file: &File, max: u64) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file()
        || ![0, unsafe { libc::geteuid() }].contains(&m.uid())
        || m.mode() & 0o7022 != 0
        || m.nlink() != 1
        || m.len() == 0
        || m.len() > max
    {
        return Err(invalid("artifact metadata rejected"));
    }
    Ok(())
}
fn copy_hash(
    file: &mut File,
    max: u64,
    out: &mut impl Write,
    active: &impl Fn() -> io::Result<()>,
) -> io::Result<[u8; 32]> {
    file.rewind()?;
    let mut sha = Sha256::new();
    let mut buffer = [0; 65536];
    let mut size = 0;
    loop {
        active()?;
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > max {
            return Err(invalid("artifact size limit"));
        }
        out.write_all(&buffer[..n])?;
        sha.update(&buffer[..n]);
    }
    Ok(sha.finalize().into())
}
pub struct VerifiedArtifact {
    file: File,
    digest: [u8; 32],
    max: u64,
}
fn directory(path: &Path, private: bool) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)?;
    let m = dir.metadata()?;
    let euid = unsafe { libc::geteuid() };
    if ![euid, 0].contains(&m.uid())
        || m.mode() & 0o022 != 0
        || private && (m.uid() != euid || m.mode() & 0o077 != 0)
    {
        return Err(invalid("untrusted artifact directory"));
    }
    Ok(dir)
}
fn at(dir: &File, name: &OsStr, flags: i32) -> io::Result<File> {
    if Path::new(name).file_name() != Some(name) {
        return Err(invalid("artifact name rejected"));
    }
    let name = CString::new(name.as_bytes()).map_err(|_| invalid("artifact name rejected"))?;
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
            0o600 as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(raw) })
}
/// The enclosing storage root and its ancestors are provisioned by the daemon.
/// Open the immediate directory without following links, then resolve only a leaf.
pub fn verify_opened_artifact(
    path: &Path,
    expected: [u8; 32],
    max: u64,
) -> io::Result<VerifiedArtifact> {
    verify_while_active(path, expected, max, &|| Ok(()))
}
pub fn verify_while_active(
    path: &Path,
    expected: [u8; 32],
    max: u64,
    active: &impl Fn() -> io::Result<()>,
) -> io::Result<VerifiedArtifact> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing artifact parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid("missing artifact name"))?;
    let dir = directory(
        if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        },
        false,
    )?;
    verify(at(&dir, name, libc::O_RDONLY)?, expected, max, active)
}
fn verify(
    mut file: File,
    expected: [u8; 32],
    max: u64,
    active: &impl Fn() -> io::Result<()>,
) -> io::Result<VerifiedArtifact> {
    check_file(&file, max)?;
    if copy_hash(&mut file, max, &mut io::sink(), active)? != expected {
        return Err(invalid("artifact checksum mismatch"));
    }
    file.rewind()?;
    Ok(VerifiedArtifact {
        file,
        digest: expected,
        max,
    })
}
pub struct SealedArtifact {
    path: PathBuf,
    parent: File,
    pin: File,
    retained: bool,
}
impl SealedArtifact {
    pub fn retain(mut self) {
        self.retained = true;
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}
fn unlink_owned(parent: &File, path: &Path, file: &File) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("missing artifact name"))?;
    let opened = file.metadata()?;
    let entry = at(parent, name, libc::O_RDONLY)?.metadata()?;
    if (entry.dev(), entry.ino()) != (opened.dev(), opened.ino()) {
        return Err(invalid("sealed artifact replaced"));
    }
    unlink_leaf(parent, name)
}
fn unlink_leaf(parent: &File, name: &OsStr) -> io::Result<()> {
    let name = CString::new(name.as_bytes()).map_err(|_| invalid("artifact name rejected"))?;
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
impl Drop for SealedArtifact {
    fn drop(&mut self) {
        if !self.retained {
            let _ = unlink_owned(&self.parent, &self.path, &self.pin);
        }
    }
}
#[cfg(target_os = "macos")]
fn clone_verified(source: &File, parent: &File, name: &OsStr) -> io::Result<bool> {
    if source.metadata()?.dev() != parent.metadata()?.dev() {
        return Ok(false);
    }
    if Path::new(name).file_name() != Some(name) {
        return Err(invalid("artifact name rejected"));
    }
    let name = CString::new(name.as_bytes()).map_err(|_| invalid("artifact name rejected"))?;
    if unsafe { libc::fclonefileat(source.as_raw_fd(), parent.as_raw_fd(), name.as_ptr(), 0) } == 0
    {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EXDEV | libc::ENOTSUP) => Ok(false),
        _ => Err(error),
    }
}

#[cfg(not(target_os = "macos"))]
fn clone_verified(_source: &File, _parent: &File, _name: &OsStr) -> io::Result<bool> {
    Ok(false)
}

impl VerifiedArtifact {
    pub fn file(&self) -> &File {
        &self.file
    }
    pub fn seal(&mut self, private_dir: &Path, name: &OsStr) -> io::Result<SealedArtifact> {
        self.seal_while_active(private_dir, name, &|| Ok(()))
    }
    pub fn seal_while_active(
        &mut self,
        private_dir: &Path,
        name: &OsStr,
        active: &impl Fn() -> io::Result<()>,
    ) -> io::Result<SealedArtifact> {
        active()?;
        let parent = directory(private_dir, true)?;
        let path = private_dir.join(name);
        check_file(&self.file, self.max)?;
        let cloned = clone_verified(&self.file, &parent, name)?;
        let mut out = match at(
            &parent,
            name,
            if cloned {
                libc::O_RDONLY
            } else {
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL
            },
        ) {
            Ok(file) => file,
            Err(error) if cloned => {
                unlink_leaf(&parent, name)?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let target = match out.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                unlink_leaf(&parent, name)?;
                return Err(error);
            }
        };
        let result = (|| {
            active()?;
            let source = self.file.metadata()?;
            if (source.dev(), source.ino()) == (target.dev(), target.ino()) {
                return Err(invalid("sealed artifact shares its source inode"));
            }
            if !cloned && copy_hash(&mut self.file, self.max, &mut out, active)? != self.digest {
                return Err(invalid("source changed during staging"));
            }
            out.set_permissions(Permissions::from_mode(0o400))?;
            out.sync_all()?;
            let verified = verify(
                at(&parent, name, libc::O_RDONLY)?,
                self.digest,
                self.max,
                active,
            )?;
            let a = out.metadata()?;
            let b = verified.file.metadata()?;
            if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                return Err(invalid("staged artifact replaced"));
            }
            Ok(verified.file)
        })();
        match result {
            Ok(pin) => Ok(SealedArtifact {
                path,
                parent,
                pin,
                retained: false,
            }),
            Err(e) => {
                unlink_owned(&parent, &path, &out)?;
                Err(e)
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod clone_tests {
    use super::*;
    #[test]
    fn apfs_clone_uses_an_open_descriptor_and_propagates_existing_destination() {
        let root = std::env::temp_dir().join(format!("artifact-clone-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, Permissions::from_mode(0o700)).unwrap();
        let path = root.join("source");
        std::fs::write(&path, vec![3; 65536]).unwrap();
        let source = File::open(&path).unwrap();
        let parent = directory(&root, true).unwrap();
        assert!(clone_verified(&source, &parent, OsStr::new("clone")).unwrap());
        assert_eq!(
            clone_verified(&source, &parent, OsStr::new("clone"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        std::fs::write(path, b"changed").unwrap();
        assert_eq!(std::fs::read(root.join("clone")).unwrap(), vec![3; 65536]);
        std::fs::remove_dir_all(root).unwrap();
    }
}
