//! ATW2: directory/file records (u16 BE path length + UTF-8 path), files
//! additionally carry a strict executable byte (0/1), u64 BE length, u32 BE sized chunks and a raw SHA-256.
//! End carries SHA-256 of all canonical records in bytewise path order.
//! Decode into a new private staging directory; publish only after success.
use crate::invalid;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
    time::{Duration, Instant},
};

pub const MAX_FILES: usize = 4096;
pub const MAX_ENTRIES: usize = 8192;
pub const MAX_FILE: u64 = 16 << 20;
pub const MAX_TOTAL: u64 = 64 << 20;
pub const MAX_DEPTH: usize = 32;
pub const MAX_PATH: usize = 1024;
pub const MAX_DATA: usize = 64 << 10;
pub const STREAM_TIMEOUT: Duration = Duration::from_secs(300);
const MAGIC: &[u8; 4] = b"ATW2";
const FLAGS: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| invalid("path contains NUL"))
}
fn check_path(path: &str) -> io::Result<()> {
    if path.len() > MAX_PATH || path.split('/').count() > MAX_DEPTH {
        return Err(invalid("path limit"));
    }
    for part in path.split('/') {
        if matches!(part, "" | "." | "..")
            || part
                .chars()
                .any(|c| c.is_control() || c == '\\' || c == ':')
            || crate::workspace_names::reserved(part)
        {
            return Err(invalid("workspace path rejected"));
        }
    }
    Ok(())
}
fn open_at(parent: &File, name: &str, flags: i32) -> io::Result<File> {
    let name = cstr(name)?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | FLAGS,
            0o600 as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(raw) })
}
fn root_dir(path: &Path) -> io::Result<File> {
    let abs = std::path::absolute(path)?;
    #[cfg(target_os = "macos")]
    let abs = ["/tmp", "/var", "/etc"]
        .into_iter()
        .find_map(|alias| {
            abs.strip_prefix(alias)
                .ok()
                .map(|p| Path::new("/private").join(&alias[1..]).join(p))
        })
        .unwrap_or(abs);
    let mut root = OpenOptions::new()
        .read(true)
        .custom_flags(FLAGS | libc::O_DIRECTORY)
        .open("/")?;
    for part in abs.components() {
        match part {
            std::path::Component::RootDir => (),
            std::path::Component::Normal(name) => {
                root = open_at(
                    &root,
                    name.to_str()
                        .ok_or_else(|| invalid("invalid stream root"))?,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )?;
            }
            _ => return Err(invalid("invalid stream root")),
        }
    }
    Ok(root)
}
struct Directory(*mut libc::DIR);
impl Drop for Directory {
    fn drop(&mut self) {
        unsafe { libc::closedir(self.0) };
    }
}
#[cfg(target_os = "macos")]
unsafe fn errno() -> *mut libc::c_int {
    unsafe { libc::__error() }
}
#[cfg(target_os = "linux")]
unsafe fn errno() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}
fn names(dir: &File, limit: usize) -> io::Result<Vec<String>> {
    let copy = open_at(dir, ".", libc::O_RDONLY | libc::O_DIRECTORY)?;
    let stream = unsafe { libc::fdopendir(copy.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = copy.into_raw_fd();
    let stream = Directory(stream);
    let mut names = Vec::new();
    loop {
        let p = unsafe {
            *errno() = 0;
            libc::readdir(stream.0)
        };
        if p.is_null() {
            return if unsafe { *errno() } == 0 {
                Ok(names)
            } else {
                Err(io::Error::last_os_error())
            };
        }
        let name = unsafe { CStr::from_ptr((*p).d_name.as_ptr()) }
            .to_str()
            .map_err(|_| invalid("non UTF-8 path"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        if names.len() >= limit {
            return Err(invalid("entry count limit"));
        }
        names.push(name.to_owned());
    }
}
fn parent_for(root: &File, path: &str) -> io::Result<File> {
    let mut parent = root.try_clone()?;
    if let Some((dirs, _)) = path.rsplit_once('/') {
        for name in dirs.split('/') {
            parent = open_at(&parent, name, libc::O_RDONLY | libc::O_DIRECTORY)?
        }
    }
    Ok(parent)
}
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    files: usize,
    file: u64,
    total: u64,
}
impl Limits {
    pub fn new(files: u32, file: u64, total: u64) -> Self {
        Self {
            files: MAX_FILES.min(files as usize),
            file: MAX_FILE.min(file),
            total: MAX_TOTAL.min(total),
        }
    }
}
impl Default for Limits {
    fn default() -> Self {
        Self::new(MAX_FILES as u32, MAX_FILE, MAX_TOTAL)
    }
}
struct Entry {
    executable: bool,
    kind: u8,
    size: u64,
    hash: [u8; 32],
}
#[derive(Default)]
struct Manifest {
    limits: Limits,
    folded: BTreeSet<String>,
    entries: BTreeMap<String, Entry>,
    files: usize,
    total: u64,
}
impl Manifest {
    fn reserve(&mut self, kind: u8, path: &str, size: u64) -> io::Result<()> {
        check_path(path)?;
        if self.entries.len() >= MAX_ENTRIES || self.entries.contains_key(path) {
            return Err(invalid("duplicate or excess workspace entry"));
        }
        if !self.folded.insert(crate::workspace_names::key(path)) {
            return Err(invalid("workspace name collision"));
        }
        if let Some((p, _)) = path.rsplit_once('/') {
            if self.entries.get(p).is_none_or(|entry| entry.kind != b'D') {
                return Err(invalid("missing declared parent directory"));
            }
        }
        if kind == b'F' {
            if size > self.limits.file
                || size > self.limits.total - self.total
                || self.files >= self.limits.files
            {
                return Err(invalid("workspace file limit"));
            }
            self.files += 1;
            self.total += size;
        }
        self.entries.insert(
            path.into(),
            Entry {
                executable: false,
                kind,
                size,
                hash: [0; 32],
            },
        );
        Ok(())
    }
    fn digest(&self) -> [u8; 32] {
        let mut sha = Sha256::new();
        for (path, e) in &self.entries {
            sha.update([e.kind, u8::from(e.executable)]);
            sha.update((path.len() as u16).to_be_bytes());
            sha.update(path);
            sha.update(e.size.to_be_bytes());
            sha.update(e.hash);
        }
        sha.finalize().into()
    }
}
fn bytes<R: Read, const N: usize>(r: &mut R) -> io::Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}
fn deadline(end: Instant) -> io::Result<()> {
    if Instant::now() >= end {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(())
    }
}
struct Timed<T> {
    remaining: u64,
    inner: T,
    end: Instant,
}
impl<T: Read> Read for Timed<T> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        deadline(self.end)?;
        if b.len() as u64 > self.remaining {
            return Err(invalid("stream byte limit"));
        }
        let n = self.inner.read(b)?;
        self.remaining -= n as u64;
        deadline(self.end)?;
        Ok(n)
    }
}
impl<T: Write> Write for Timed<T> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        deadline(self.end)?;
        if b.len() as u64 > self.remaining {
            return Err(invalid("stream byte limit"));
        }
        let n = self.inner.write(b)?;
        self.remaining -= n as u64;
        deadline(self.end)?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
pub fn decode_into(input: &mut impl Read, destination: &Path) -> io::Result<String> {
    decode_checked(input, destination, Limits::default(), |_| false)
}

/// Signed lengths bound allocation. The host checks each entire bounded file (including
/// matches across frame boundaries) before creating it in its private staging tree.
pub fn decode_checked(
    input: &mut impl Read,
    destination: &Path,
    limits: Limits,
    contains_credential: impl Fn(&[u8]) -> bool,
) -> io::Result<String> {
    let root = root_dir(destination)?;
    let meta = root.metadata()?;
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(invalid("staging directory is not private"));
    }
    names(&root, 0)?;
    let r = &mut Timed {
        inner: input,
        end: Instant::now() + STREAM_TIMEOUT,
        remaining: MAX_TOTAL,
    };
    if bytes::<_, 4>(r)? != *MAGIC {
        return Err(invalid("stream version"));
    }
    let mut manifest = Manifest {
        limits,
        ..Default::default()
    };
    let mut previous = String::new();
    let mut buffer = vec![0; MAX_DATA];
    loop {
        let [kind] = bytes(r)?;
        if kind == b'E' {
            break;
        }
        if !matches!(kind, b'D' | b'F')
            || manifest.entries.len() >= MAX_ENTRIES
            || kind == b'F' && manifest.files >= MAX_FILES
        {
            return Err(invalid("workspace entry rejected"));
        }
        let len = u16::from_be_bytes(bytes(r)?) as usize;
        if !(1..=MAX_PATH).contains(&len) {
            return Err(invalid("path length"));
        }
        r.read_exact(&mut buffer[..len])?;
        let path = std::str::from_utf8(&buffer[..len])
            .map_err(|_| invalid("non UTF-8 path"))?
            .to_owned();
        if contains_credential(path.as_bytes()) {
            return Err(invalid("credential excluded"));
        }
        if !previous.is_empty()
            && previous.split('/').cmp(path.split('/')) != std::cmp::Ordering::Less
        {
            return Err(invalid("workspace record order"));
        }
        previous.clone_from(&path);
        let executable = if kind == b'F' {
            match bytes(r)? {
                [0] => false,
                [1] => true,
                _ => return Err(invalid("invalid executable bit")),
            }
        } else {
            false
        };
        let size = if kind == b'F' {
            u64::from_be_bytes(bytes(r)?)
        } else {
            0
        };
        manifest.reserve(kind, &path, size)?;
        let parent = parent_for(&root, &path)?;
        let name = path.rsplit('/').next().unwrap();
        if kind == b'D' {
            if unsafe { libc::mkdirat(parent.as_raw_fd(), cstr(name)?.as_ptr(), 0o700) } < 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            let mut content = Vec::with_capacity(size as usize);
            let mut left = size;
            let mut hash = Sha256::new();
            while left > 0 {
                let n = u32::from_be_bytes(bytes(r)?) as usize;
                if n == 0 || n > MAX_DATA || n as u64 > left {
                    return Err(invalid("data frame limit"));
                }
                r.read_exact(&mut buffer[..n])?;
                content.extend_from_slice(&buffer[..n]);
                hash.update(&buffer[..n]);
                left -= n as u64;
            }
            let actual: [u8; 32] = hash.finalize().into();
            if bytes::<_, 32>(r)? != actual {
                return Err(invalid("file digest mismatch"));
            }
            if contains_credential(&content) {
                return Err(invalid("credential excluded"));
            }
            let mut file = open_at(&parent, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
            file.write_all(&content)?;
            file.set_permissions(std::fs::Permissions::from_mode(if executable {
                0o700
            } else {
                0o600
            }))?;
            let entry = manifest.entries.get_mut(&path).unwrap();
            entry.hash = actual;
            entry.executable = executable;
        }
    }
    let digest = manifest.digest();
    if bytes::<_, 32>(r)? != digest {
        return Err(invalid("manifest digest mismatch"));
    }
    Ok(hex::encode(digest))
}
fn walk(
    dir: &File,
    prefix: &str,
    manifest: &mut Manifest,
    enumerated: &mut usize,
    w: &mut impl Write,
    buffer: &mut [u8],
) -> io::Result<()> {
    let mut children = names(dir, MAX_ENTRIES - *enumerated)?;
    *enumerated += children.len();
    children.sort_unstable();
    for name in children {
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        check_path(&path)?;
        let mut st = MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                cstr(&name)?.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let st = unsafe { st.assume_init() };
        let kind = match st.st_mode & libc::S_IFMT {
            libc::S_IFREG if st.st_nlink == 1 => b'F',
            libc::S_IFDIR => b'D',
            _ => return Err(invalid("link or special entry")),
        };
        let mut entry = open_at(
            dir,
            &name,
            if kind == b'D' {
                libc::O_DIRECTORY
            } else {
                libc::O_RDONLY
            },
        )?;
        let m = entry.metadata()?;
        if m.ino() != st.st_ino
            || u128::from(m.dev()) != st.st_dev as u128
            || (kind == b'F' && (!m.is_file() || m.nlink() != 1))
        {
            return Err(invalid("unstable workspace entry"));
        }
        let size = if kind == b'F' { m.len() } else { 0 };
        manifest.reserve(kind, &path, size)?;
        w.write_all(&[kind])?;
        w.write_all(&(path.len() as u16).to_be_bytes())?;
        w.write_all(path.as_bytes())?;
        if kind == b'D' {
            walk(&entry, &path, manifest, enumerated, w, buffer)?;
            continue;
        }
        let executable = m.mode() & 0o111 != 0;
        manifest.entries.get_mut(&path).unwrap().executable = executable;
        w.write_all(&[u8::from(executable)])?;
        w.write_all(&size.to_be_bytes())?;
        let mut left = size;
        let mut hash = Sha256::new();
        while left > 0 {
            let n = left.min(buffer.len() as u64) as usize;
            entry.read_exact(&mut buffer[..n])?;
            hash.update(&buffer[..n]);
            w.write_all(&(n as u32).to_be_bytes())?;
            w.write_all(&buffer[..n])?;
            left -= n as u64;
        }
        if entry.read(&mut buffer[..1])? != 0 {
            return Err(invalid("file grew during transfer"));
        }
        let actual: [u8; 32] = hash.finalize().into();
        w.write_all(&actual)?;
        manifest.entries.get_mut(&path).unwrap().hash = actual;
    }
    Ok(())
}
pub fn encode_from(output: &mut impl Write, source: &Path) -> io::Result<String> {
    encode_verified(output, source, |_, _, _, _| true)
}

/// Check the manifest of the exact file descriptions streamed before sending the end record.
pub fn encode_verified(
    output: &mut impl Write,
    source: &Path,
    mut accepts: impl FnMut(&str, u64, bool, &[u8; 32]) -> bool,
) -> io::Result<String> {
    let root = root_dir(source)?;
    let w = &mut Timed {
        inner: output,
        end: Instant::now() + STREAM_TIMEOUT,
        remaining: MAX_TOTAL,
    };
    w.write_all(MAGIC)?;
    let mut manifest = Manifest::default();
    walk(&root, "", &mut manifest, &mut 0, w, &mut vec![0; MAX_DATA])?;
    if manifest.entries.iter().any(|(path, file)| {
        file.kind == b'F' && !accepts(path, file.size, file.executable, &file.hash)
    }) {
        return Err(invalid("baseline mismatch"));
    }
    let digest = manifest.digest();
    w.write_all(b"E")?;
    w.write_all(&digest)?;
    Ok(hex::encode(digest))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quota_rejects_before_materializing_an_entry() {
        let mut manifest = Manifest::default();
        for n in 0..MAX_TOTAL / MAX_FILE {
            manifest.reserve(b'F', &n.to_string(), MAX_FILE).unwrap()
        }
        assert!(manifest.reserve(b'F', "over", 1).is_err());
        for n in manifest.files..MAX_FILES {
            manifest.reserve(b'F', &n.to_string(), 0).unwrap()
        }
        assert!(manifest.reserve(b'F', "over", 0).is_err());
        for n in MAX_FILES..MAX_ENTRIES {
            manifest.reserve(b'D', &n.to_string(), 0).unwrap()
        }
        assert!(manifest.reserve(b'D', "over", 0).is_err());
        assert_eq!(manifest.entries.len(), MAX_ENTRIES);
    }
}
