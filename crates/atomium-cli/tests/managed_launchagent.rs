#![cfg(target_os = "macos")]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    source: PathBuf,
    canary: String,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        let source = root.join("target/debug");
        let home = root.join("home");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir(&home).unwrap();
        fs::copy(
            env!("CARGO_BIN_EXE_atomium-cli"),
            source.join("atomium-cli"),
        )
        .unwrap();
        Self {
            root,
            home,
            source,
            canary: format!("fixture-{}", uuid::Uuid::now_v7()),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(self.source.join("atomium-cli"))
            .env_clear()
            .env("HOME", &self.home)
            .env("TEST_SECRET", &self.canary)
            .args(["daemon", "launchagent"])
            .args(args)
            .output()
            .unwrap()
    }

    fn install(&self) -> bool {
        let output = self.run(&["install", "--write"]);
        for stream in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(&self.canary));
        }
        output.status.success()
    }

    fn binary(&self, name: &str, bytes: &[u8], mode: u32) {
        let path = self.source.join(name);
        fs::write(&path, bytes).unwrap();
        chmod(&path, mode);
    }
    fn plist(&self) -> PathBuf {
        self.home
            .join("Library/LaunchAgents/io.atomium.daemon.plist")
    }
    fn bin(&self) -> PathBuf {
        self.home.join("Library/Application Support/Atomium/bin")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn print_before_build_install_signed_siblings_and_replace_one_generation() {
    let f = Fixture::new();
    let print = f.run(&["print"]);
    assert!(print.status.success());
    assert!(!f.plist().exists());
    for name in ["atomiumd", "atomium-portal"] {
        fs::copy("/usr/bin/true", f.source.join(name)).unwrap();
        chmod(&f.source.join(name), 0o755);
    }
    assert!(f.install());
    let plist = fs::read_to_string(f.plist()).unwrap();
    assert_eq!(plist.as_bytes(), print.stdout);
    assert!(plist.contains(f.bin().join("atomiumd").to_str().unwrap()));
    assert!(plist.contains("launchd-bootstrap.err.log"));
    assert!(!plist.contains(f.source.to_str().unwrap()));
    assert!(Command::new("/usr/bin/plutil")
        .arg("-lint")
        .arg(f.plist())
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(mode(&f.bin()), 0o700);
    let manifest = fs::read_to_string(f.bin().join("manifest.json")).unwrap();
    assert_eq!(mode(&f.bin().join("manifest.json")), 0o600);
    assert!(!manifest.contains(&f.canary) && !plist.contains(&f.canary));
    let manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(manifest.as_object().unwrap().len(), 5);
    assert_eq!(manifest["cdhash"].as_str().unwrap().len(), 40);
    for (name, key) in [("atomiumd", "sha256"), ("atomium-portal", "portal_sha256")] {
        let src = fs::read(f.source.join(name)).unwrap();
        let dest = f.bin().join(name);
        assert_eq!(fs::read(&dest).unwrap(), src);
        assert_eq!(mode(&dest), 0o755);
        assert_eq!(
            manifest[key],
            atomium_core::EncryptedVault::digest_hex(&src)
        );
    }
    let original_manifest = fs::read(f.bin().join("manifest.json")).unwrap();
    let original_daemon = fs::read(f.bin().join("atomiumd")).unwrap();
    let original_portal = fs::read(f.bin().join("atomium-portal")).unwrap();
    // A signed but modified companion rejects an otherwise valid upgrade.
    let mut corrupt = fs::read(f.source.join("atomium-portal")).unwrap();
    let offset = corrupt.len() / 2;
    corrupt[offset] ^= 1;
    f.binary("atomium-portal", &corrupt, 0o755);
    fs::copy("/usr/bin/false", f.source.join("atomiumd")).unwrap();
    assert!(!f.install());
    assert_eq!(fs::read(f.bin().join("atomiumd")).unwrap(), original_daemon);
    assert_eq!(
        fs::read(f.bin().join("atomium-portal")).unwrap(),
        original_portal
    );
    assert_eq!(
        fs::read(f.bin().join("manifest.json")).unwrap(),
        original_manifest
    );
    assert_eq!(fs::read_to_string(f.plist()).unwrap(), plist);
    fs::remove_file(f.source.join("atomium-portal")).unwrap();
    f.binary("atomiumd", b"new daemon", 0o755);
    assert!(!f.install());
    assert_eq!(fs::read_to_string(f.plist()).unwrap(), plist);
    assert_eq!(
        fs::read(f.bin().join("atomiumd")).unwrap(),
        fs::read("/usr/bin/true").unwrap()
    );
    fs::copy("/usr/bin/false", f.source.join("atomiumd")).unwrap();
    assert!(f.install());
    assert_eq!(
        fs::read(f.bin().join("atomiumd")).unwrap(),
        fs::read("/usr/bin/false").unwrap()
    );
    assert!(!f.bin().join("atomium-portal").exists());
    let m: serde_json::Value =
        serde_json::from_slice(&fs::read(f.bin().join("manifest.json")).unwrap()).unwrap();
    assert_eq!(m["cdhash"].as_str().unwrap().len(), 40);
    assert!(m.get("portal_sha256").is_none());
    let installed = fs::read(f.bin().join("atomiumd")).unwrap();
    let plist = fs::read(f.plist()).unwrap();
    assert!(Command::new("/usr/bin/codesign")
        .args(["--remove-signature"])
        .arg(f.source.join("atomiumd"))
        .output()
        .unwrap()
        .status
        .success());
    assert!(!f.install());
    assert_eq!(fs::read(f.bin().join("atomiumd")).unwrap(), installed);
    assert_eq!(fs::read(f.plist()).unwrap(), plist);
}

#[test]
fn untrusted_sources_and_slot_symlinks_never_publish() {
    let f = Fixture::new();
    let daemon = f.source.join("atomiumd");
    symlink("/usr/bin/true", &daemon).unwrap();
    assert!(!f.install() && !f.plist().exists());
    fs::remove_file(&daemon).unwrap();
    let fifo = std::ffi::CString::new(daemon.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o755) }, 0);
    assert!(!f.install() && !f.plist().exists());
    fs::remove_file(&daemon).unwrap();
    for mode in [0o666, 0o777, 0o644] {
        f.binary("atomiumd", b"daemon", mode);
        assert!(!f.install() && !f.plist().exists());
    }
    chmod(&daemon, 0o755);
    chmod(&f.source, 0o777);
    assert!(!f.install() && !f.plist().exists());
    chmod(&f.source, 0o755);
    assert!(!f.bin().exists());
    fs::create_dir_all(f.bin().parent().unwrap()).unwrap();
    fs::create_dir(f.bin()).unwrap();
    chmod(&f.bin(), 0o777);
    assert!(!f.install() && !f.plist().exists());
    fs::remove_dir(f.bin()).unwrap();
    symlink(&f.source, f.bin()).unwrap();
    assert!(!f.install() && !f.plist().exists());
    assert_eq!(fs::read(daemon).unwrap(), b"daemon");
}
