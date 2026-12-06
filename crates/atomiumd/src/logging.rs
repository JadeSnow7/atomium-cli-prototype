use anyhow::Result;
use atomium_core::managed_fs::{ensure_user_directory, lock_directory, open_log_file};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing_subscriber::fmt::MakeWriter;

const LIMIT: u64 = 10 * 1024 * 1024;
const ACTIVE: &str = "atomiumd.log";
const PREVIOUS: &str = "atomiumd.log.1";
const OLDEST: &str = "atomiumd.log.2";

struct RollingLog {
    dir: PathBuf,
    _lock: File,
    active: Mutex<Option<File>>,
}

impl RollingLog {
    fn open(dir: &Path) -> Result<Self> {
        let lock = ensure_user_directory(dir, true)?;
        lock_directory(&lock)?;
        truncate_bootstrap(dir)?;
        for (name, max) in [(OLDEST, LIMIT), (PREVIOUS, LIMIT), (ACTIVE, LIMIT)] {
            match open_log_file(&dir.join(name), false) {
                Ok(file) if file.metadata()?.len() > max => file.set_len(0)?,
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let file = open_log_file(&dir.join(ACTIVE), true)?;
        Ok(Self {
            dir: dir.into(),
            _lock: lock,
            active: Mutex::new(Some(file)),
        })
    }
}

impl<'a> MakeWriter<'a> for RollingLog {
    type Writer = &'a Self;
    fn make_writer(&'a self) -> Self::Writer {
        self
    }
}

impl Write for &RollingLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut active = self.active.lock().expect("rolling log mutex poisoned");
        let path = self.dir.join(ACTIVE);
        if let Some(file) = active.as_ref() {
            let size = file.metadata()?.len();
            if size + bytes.len() as u64 > LIMIT && size > 0 {
                let previous = self.dir.join(PREVIOUS);
                match fs::rename(&previous, self.dir.join(OLDEST)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                fs::rename(&path, previous)?;
                *active = None;
            }
        }
        if active.is_none() {
            *active = Some(open_log_file(&path, true)?);
        }
        // tracing-subscriber supplies one formatted event per write_all. Consume
        // the entire event even when discarding its oversized suffix.
        active
            .as_mut()
            .unwrap()
            .write_all(&bytes[..bytes.len().min(LIMIT as usize)])?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    } // File writes are unbuffered.
}

pub(crate) fn prepare_bootstrap() -> Result<()> {
    if let Some(dir) = std::env::var_os("ATOMIUM_LOG_DIR") {
        truncate_bootstrap(Path::new(&dir))?;
    }
    Ok(())
}

fn truncate_bootstrap(dir: &Path) -> Result<()> {
    ensure_user_directory(dir, true)?;
    match open_log_file(&dir.join("launchd-bootstrap.err.log"), false) {
        Ok(file) if file.metadata()?.len() > 1024 * 1024 => file.set_len(0)?,
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

pub(crate) fn init() -> Result<()> {
    let fmt = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env());
    if let Some(dir) = std::env::var_os("ATOMIUM_LOG_DIR") {
        fmt.with_ansi(false)
            .with_writer(RollingLog::open(Path::new(&dir))?)
            .try_init()
            .map_err(|e| anyhow::anyhow!("cannot initialize managed logging: {e}"))?;
    } else {
        // A test or embedding application may already own the global subscriber.
        let _ = fmt.try_init();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn rotation_enforces_bytes_modes_and_secret_boundary() {
        let root = std::env::temp_dir().join(format!("log-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&root).unwrap();
        let bootstrap = root.join("launchd-bootstrap.err.log");
        File::create(&bootstrap)
            .unwrap()
            .set_len(1024 * 1024 + 1)
            .unwrap();
        File::create(root.join(ACTIVE))
            .unwrap()
            .set_len(LIMIT + 1)
            .unwrap();
        let writer = RollingLog::open(&root).unwrap();
        assert_eq!(fs::metadata(&bootstrap).unwrap().len(), 0);
        assert_eq!(fs::metadata(root.join(ACTIVE)).unwrap().len(), 0);
        assert_eq!(
            fs::metadata(&bootstrap).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Exercise both a single oversized event and concurrent ordinary writes.
        writer
            .make_writer()
            .write_all(&vec![b'x'; LIMIT as usize + 1])
            .unwrap();
        assert_eq!(fs::metadata(root.join(ACTIVE)).unwrap().len(), LIMIT);
        let canary = uuid::Uuid::now_v7().to_string();
        let safe =
            crate::redact::SecretRedactor::from_secret_bytes(canary.as_bytes()).redact(&canary);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let mut record = vec![b'z'; 1024 * 1024];
                    record[..safe.len()].copy_from_slice(safe.as_bytes());
                    for _ in 0..9 {
                        writer.make_writer().write_all(&record).unwrap();
                    }
                });
            }
        });
        let mut bytes = 0;
        assert_eq!(fs::read_dir(&root).unwrap().count(), 4);
        for name in [ACTIVE, PREVIOUS, OLDEST] {
            let file = root.join(name);
            let meta = fs::metadata(&file).unwrap();
            assert!(meta.len() <= LIMIT);
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            let data = fs::read(file).unwrap();
            let content = std::str::from_utf8(&data).unwrap();
            assert!(content.contains(&safe));
            assert!(!content.contains(&canary));
            bytes += meta.len();
        }
        assert!(bytes <= 3 * LIMIT);
        drop(writer);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn symlinks_and_hardlinks_cannot_redirect_log_writes() {
        let root = std::env::temp_dir().join(format!("log-{}", uuid::Uuid::now_v7()));
        let dir = root.join("logs");
        fs::create_dir_all(&dir).unwrap();
        let outside = root.join("external");
        fs::write(&outside, b"unchanged").unwrap();
        let link = root.join("link");
        symlink(&dir, &link).unwrap();
        assert!(RollingLog::open(&link).is_err());
        assert!(RollingLog::open(&link.join("nested")).is_err());
        for name in [ACTIVE, PREVIOUS, OLDEST, "launchd-bootstrap.err.log"] {
            let path = dir.join(name);
            symlink(&outside, &path).unwrap();
            assert!(RollingLog::open(&dir).is_err());
            fs::remove_file(&path).unwrap();
            fs::hard_link(&outside, &path).unwrap();
            assert!(RollingLog::open(&dir).is_err());
            fs::remove_file(path).unwrap();
        }
        assert_eq!(fs::read(outside).unwrap(), b"unchanged");
        fs::remove_dir_all(root).unwrap();
    }
}
