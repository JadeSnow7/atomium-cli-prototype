use anyhow::{ensure, Context, Result};
use atomium_core::managed_fs::{ensure_user_directory, lock_directory, open_log_file};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn trusted_source(meta: &fs::Metadata) -> bool {
    (meta.uid() == 0 || meta.uid() == unsafe { libc::geteuid() }) && meta.mode() & 0o022 == 0
}

fn executable(parent: &File, name: &CStr) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !trusted_source(&meta) || !meta.is_file() || meta.mode() & 0o111 == 0 {
        return Err(io::Error::other("untrusted sibling executable"));
    }
    Ok(file)
}

#[cfg(target_os = "macos")]
fn verify_signature(path: &Path) -> Result<Option<String>> {
    use std::process::Command;
    let codesign = |args: &[&str]| {
        Command::new("/usr/bin/codesign")
            .env_clear()
            .env("LC_ALL", "C")
            .args(args)
            .arg(path)
            .output()
    };
    let display = codesign(&["--display", "--verbose=4"])?;
    let detail = String::from_utf8_lossy(&display.stderr);
    ensure!(
        display.status.success() && detail.lines().any(|line| line.starts_with("Format=Mach-O")),
        "staged executable requires a signed Mach-O binary"
    );
    ensure!(
        codesign(&["--verify", "--strict"])?.status.success(),
        "staged executable signature rejected"
    );
    let cdhash = detail
        .lines()
        .find_map(|line| line.strip_prefix("CDHash="))
        .filter(|hash| hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .context("staged executable lacks a valid CDHash")?;
    Ok(Some(cdhash.to_owned()))
}

fn stage_binary(mut source: File, path: &Path) -> Result<(String, Option<String>)> {
    let mut staged = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    io::copy(&mut source, &mut staged)?;
    staged.set_permissions(fs::Permissions::from_mode(0o755))?;
    staged.sync_all()?;
    drop(staged);
    #[cfg(target_os = "macos")]
    let cdhash = verify_signature(path)?;
    #[cfg(not(target_os = "macos"))]
    let cdhash = None;
    Ok((
        atomium_core::managed_fs::sha256_reader(File::open(path)?)?,
        cdhash,
    ))
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    Ok(())
}

/// Publish daemon, shim and manifest as one generation, including removal of
/// an obsolete portal on upgrade. Both names are on the same filesystem.
fn exchange(a: &Path, b: &Path) -> io::Result<()> {
    let a = CString::new(a.as_os_str().as_bytes())?;
    let b = CString::new(b.as_os_str().as_bytes())?;
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn existing_slot(slot: &Path) -> Result<bool> {
    let meta = match fs::symlink_metadata(slot) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "insecure managed slot"
    );
    for entry in fs::read_dir(slot)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file()
                && matches!(
                    entry.file_name().to_str(),
                    Some("atomiumd" | "atomium-portal" | "manifest.json")
                ),
            "unexpected managed slot entry"
        );
    }
    Ok(true)
}

pub(super) fn install(
    cli: &Path,
    support: &Path,
    bootstrap: &Path,
    plist: &Path,
    document: &str,
) -> Result<()> {
    let source_dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(cli.parent().context("missing executable directory")?)?;
    ensure!(
        trusted_source(&source_dir.metadata()?),
        "untrusted executable directory"
    );
    let daemon = executable(&source_dir, c"atomiumd")?;
    let portal = match executable(&source_dir, c"atomium-portal") {
        Ok(file) => Some(file),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let directory = ensure_user_directory(support, true)?;
    lock_directory(&directory)?;
    let slot = support.join("bin");
    let existing = existing_slot(&slot)?;
    ensure_user_directory(bootstrap.parent().unwrap(), true)?;
    open_log_file(bootstrap, true)?;
    ensure_user_directory(plist.parent().unwrap(), false)?;
    match fs::symlink_metadata(plist) {
        Ok(m) => ensure!(m.is_file(), "unexpected plist type"),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let id = uuid::Uuid::now_v7();
    let stage = support.join(format!(".bin-{id}"));
    let temporary = plist.with_extension(format!("{id}.tmp"));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let result = (|| -> Result<()> {
        let (sha256, cdhash) = stage_binary(daemon, &stage.join("atomiumd"))?;
        let mut manifest = serde_json::json!({
            // A sibling executable need not come from the CLI's own revision.
            "source_commit": null, "sha256": sha256, "cdhash": cdhash,
            "installed_at_ms": u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?,
        });
        if let Some(portal) = portal {
            manifest["portal_sha256"] = stage_binary(portal, &stage.join("atomium-portal"))?
                .0
                .into();
        }
        write_new(
            &stage.join("manifest.json"),
            &serde_json::to_vec(&manifest)?,
            0o600,
        )?;
        write_new(&temporary, document.as_bytes(), 0o644)?;
        if existing {
            exchange(&stage, &slot)?;
        } else {
            fs::rename(&stage, &slot)?;
        }
        if let Err(e) = fs::rename(&temporary, plist) {
            if existing {
                exchange(&stage, &slot)?;
            } else {
                fs::rename(&slot, &stage)?;
            }
            return Err(e.into());
        }
        Ok(())
    })();
    for cleanup in [fs::remove_dir_all(&stage), fs::remove_file(&temporary)] {
        if let Err(e) = cleanup {
            if e.kind() != ErrorKind::NotFound {
                return Err(e.into());
            }
        }
    }
    result
}
