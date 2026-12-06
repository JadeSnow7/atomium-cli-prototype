use atomium_vm_proto::{artifact::verify_opened_artifact, workspace::*};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs,
    io::Cursor,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "l3-1-verify-files-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
#[test]
fn artifact_seal_uses_original_fd_and_checks_copied_bytes() {
    let dir = Temp::new();
    let file = dir.path().join("source");
    fs::write(&file, b"trusted").unwrap();
    let mut artifact = verify_opened_artifact(&file, digest(b"trusted"), 7).unwrap();
    fs::rename(&file, dir.path().join("old")).unwrap();
    fs::write(&file, b"changed").unwrap();
    let staged = artifact.seal(dir.path(), OsStr::new("kernel")).unwrap();
    assert_eq!(fs::read(staged.path()).unwrap(), b"trusted");
    assert_eq!(
        fs::metadata(staged.path()).unwrap().permissions().mode() & 0o777,
        0o400
    );
    fs::write(dir.path().join("old"), b"changed").unwrap();
    assert!(artifact.seal(dir.path(), OsStr::new("bad")).is_err());
    assert!(!dir.path().join("bad").exists());
    drop(staged);
    assert!(!dir.path().join("kernel").exists());
}
#[test]
fn revoked_seal_unlinks_the_partial_copy() {
    let dir = Temp::new();
    let path = dir.path().join("source");
    let bytes = vec![1; 3 * 65536];
    fs::write(&path, &bytes).unwrap();
    let mut source = verify_opened_artifact(&path, digest(&bytes), bytes.len() as u64).unwrap();
    let polls = std::cell::Cell::new(0);
    let result = source.seal_while_active(dir.path(), OsStr::new("kernel"), &|| {
        polls.set(polls.get() + 1);
        if polls.get() == 3 {
            return Err(std::io::Error::other("revoked"));
        }
        Ok(())
    });
    assert!(result.is_err());
    assert!(!dir.path().join("kernel").exists());
}

#[test]
fn artifact_rejects_symlink_hardlink_mode_size_and_digest() {
    let dir = Temp::new();
    let p = dir.path().join("image");
    let l = dir.path().join("link");
    fs::write(&p, b"x").unwrap();
    symlink(&p, &l).unwrap();
    assert!(verify_opened_artifact(&l, digest(b"x"), 1).is_err());
    assert!(verify_opened_artifact(&p, digest(b"y"), 1).is_err());
    assert!(verify_opened_artifact(&p, digest(b"x"), 0).is_err());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(verify_opened_artifact(&p, digest(b"x"), 1).is_err());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let parent_link = dir.path().join("parent-link");
    symlink(dir.path(), &parent_link).unwrap();
    assert!(verify_opened_artifact(&parent_link.join("image"), digest(b"x"), 1).is_err());
    fs::hard_link(&p, dir.path().join("alias")).unwrap();
    assert!(verify_opened_artifact(&p, digest(b"x"), 1).is_err());
    assert!(verify_opened_artifact(Path::new("/dev/null"), digest(b""), 100).is_err());
}
fn record(out: &mut Vec<u8>, kind: u8, path: &str) {
    out.push(kind);
    out.extend((path.len() as u16).to_be_bytes());
    out.extend(path.as_bytes())
}
fn roundtrip(content: &[u8]) -> Vec<u8> {
    let src = Temp::new();
    fs::create_dir(src.path().join("src")).unwrap();
    fs::write(src.path().join("src/sample"), content).unwrap();
    let mut wire = Vec::new();
    let host = encode_from(&mut wire, src.path()).unwrap();
    let dst = Temp::new();
    assert_eq!(
        decode_into(&mut Cursor::new(&wire), dst.path()).unwrap(),
        host
    );
    assert_eq!(fs::read(dst.path().join("src/sample")).unwrap(), content);
    wire
}
fn reject(bytes: &[u8]) -> std::io::Error {
    let dst = Temp::new();
    decode_into(&mut Cursor::new(bytes), dst.path()).unwrap_err()
}
fn invalid_record(wire: &[u8]) {
    assert_eq!(reject(wire).kind(), std::io::ErrorKind::InvalidData);
}
#[test]
fn actual_file_and_manifest_hashes_and_truncation() {
    let wire = roundtrip(&vec![33; MAX_DATA + 57]);
    let mut bad = wire.clone();
    let p = bad.iter().position(|&x| x == 33).unwrap();
    bad[p] ^= 1;
    reject(&bad);
    let mut bad = wire.clone();
    *bad.last_mut().unwrap() ^= 1;
    reject(&bad);
    reject(&wire[..wire.len() - 1]);
}
#[test]
fn bounded_stream_rejects_invalid_names_types_order_and_lengths() {
    for name in [
        "/a",
        "a//b",
        "../x",
        ".",
        "a/..",
        ".GiT",
        ".eNv",
        ".env.local",
        "a:b",
        "back\\slash",
        "control\u{1}",
        "unlisted/child",
        &"a".repeat(1025),
        &vec!["a"; 33].join("/"),
    ] {
        let mut b = b"ATW2".to_vec();
        record(&mut b, b'D', name);
        invalid_record(&b);
    }
    for kind in *b"LBSP" {
        let mut b = b"ATW2".to_vec();
        record(&mut b, kind, "x");
        invalid_record(&b)
    }
    let mut b = b"ATW2".to_vec();
    record(&mut b, b'D', "a");
    record(&mut b, b'D', "a");
    invalid_record(&b);
    for (size, chunk) in [(MAX_FILE + 1, 1), (64, 0), (1, 2), (MAX_FILE, 65537)] {
        let mut b = b"ATW2".to_vec();
        record(&mut b, b'F', "a");
        b.push(0);
        b.extend(size.to_be_bytes());
        b.extend((chunk as u32).to_be_bytes());
        invalid_record(&b);
    }
    let src = Temp::new();
    symlink("/dev/null", src.path().join("link")).unwrap();
    assert!(encode_from(&mut Vec::new(), src.path()).is_err());
}
#[test]
fn target_volume_name_collisions_cannot_merge_two_entries() {
    let dst = Temp::new();
    let lower = dst.path().join("probe");
    fs::write(&lower, b"").unwrap();
    let folds = dst.path().join("PROBE").exists();
    fs::remove_file(lower).unwrap();
    if !folds {
        return;
    } // Exact duplicates are checked on every volume.
    let mut wire = b"ATW2".to_vec();
    record(&mut wire, b'D', "work");
    record(&mut wire, b'D', "WORK");
    assert_eq!(
        decode_into(&mut Cursor::new(wire), dst.path())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn executable_bit_roundtrips_and_changes_the_receipt() {
    let src = Temp::new();
    let script = src.path().join("script");
    fs::write(&script, b"fixture").unwrap();
    let plain = encode_from(&mut Vec::new(), src.path()).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o6755)).unwrap();
    let mut wire = Vec::new();
    let executable = encode_from(&mut wire, src.path()).unwrap();
    assert_ne!(plain, executable);
    let dst = Temp::new();
    assert_eq!(decode_into(&mut &wire[..], dst.path()).unwrap(), executable);
    assert_eq!(
        fs::metadata(dst.path().join("script"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
}

#[test]
fn canonical_sibling_order_and_full_unicode_fold_are_required() {
    let src = Temp::new();
    let mut seed = Vec::new();
    encode_from(&mut seed, src.path()).unwrap();
    for (first, second) in [("z", "a"), ("STRASSE", "Straße"), ("K", "K")] {
        let mut wire = seed[..4].to_vec();
        record(&mut wire, b'D', first);
        record(&mut wire, b'D', second);
        invalid_record(&wire);
    }
}

#[test]
fn hardlinks_and_fifos_are_refused_without_opening_them() {
    let src = Temp::new();
    let f = src.path().join("file");
    fs::write(&f, b"x").unwrap();
    fs::hard_link(&f, src.path().join("alias")).unwrap();
    assert!(encode_from(&mut Vec::new(), src.path()).is_err());
    fs::remove_file(src.path().join("alias")).unwrap();
    let path =
        std::ffi::CString::new(src.path().join("pipe").as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    assert!(encode_from(&mut Vec::new(), src.path()).is_err());
}

#[test]
fn receiver_enforces_caller_limits_and_checks_secrets_before_writing_the_file() {
    let src = Temp::new();
    let dst = Temp::new();
    let value = format!("fixture-{:?}", std::time::SystemTime::now());
    fs::write(src.path().join("file"), value.as_bytes()).unwrap();
    let mut wire = Vec::new();
    encode_from(&mut wire, src.path()).unwrap();
    for limits in [
        Limits::new(0, u64::MAX, u64::MAX),
        Limits::new(u32::MAX, 1, u64::MAX),
        Limits::new(u32::MAX, u64::MAX, 1),
        Limits::default(),
    ] {
        assert!(
            decode_checked(&mut &wire[..], dst.path(), limits, |bytes| bytes
                .windows(value.len())
                .any(|s| s == value.as_bytes()))
            .is_err()
        );
        assert!(!dst.path().join("file").exists());
    }
}

#[test]
fn executable_flag_is_a_strict_boolean() {
    let mut bytes = b"ATW2".to_vec();
    record(&mut bytes, b'F', "script");
    bytes.push(2);
    invalid_record(&bytes);
}

#[test]
fn artifact_seal_is_independent_and_never_replaces_an_existing_leaf() {
    use std::os::unix::fs::MetadataExt;
    let root = Temp::new();
    let path = root.path().join("source");
    let bytes = vec![4; 3 * 65536];
    fs::write(&path, &bytes).unwrap();
    let mut source = verify_opened_artifact(&path, digest(&bytes), bytes.len() as u64).unwrap();
    let staged = source.seal(root.path(), OsStr::new("sealed")).unwrap();
    let original = fs::metadata(&path).unwrap();
    let copied = fs::metadata(staged.path()).unwrap();
    assert_ne!(
        (original.dev(), original.ino()),
        (copied.dev(), copied.ino())
    );
    assert_eq!(copied.nlink(), 1);
    fs::write(&path, vec![9; bytes.len()]).unwrap();
    assert_eq!(fs::read(staged.path()).unwrap(), bytes);
    let err = source
        .seal(root.path(), OsStr::new("changed"))
        .err()
        .unwrap();
    #[cfg(target_os = "macos")]
    assert_eq!(err.to_string(), "artifact checksum mismatch");
    #[cfg(not(target_os = "macos"))]
    assert_eq!(err.to_string(), "source changed during staging");
    assert!(!root.path().join("changed").exists());
    assert!(source.seal(root.path(), OsStr::new("sealed")).is_err());
    assert_eq!(fs::read(staged.path()).unwrap(), bytes);
    assert!(source.seal(root.path(), OsStr::new("../escape")).is_err());
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires a second writable volume via ATOMIUM_TEST_OTHER_VOLUME"]
fn artifact_cross_volume_copy_keeps_digest_permissions_and_independence() {
    use std::os::unix::fs::MetadataExt;
    let root = Temp::new();
    let other = std::env::var_os("ATOMIUM_TEST_OTHER_VOLUME").expect("second volume");
    let destination = PathBuf::from(other).join(format!("artifact-cross-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&destination)
        .unwrap();
    let destination = Temp(destination);
    assert_ne!(
        fs::metadata(root.path()).unwrap().dev(),
        fs::metadata(destination.path()).unwrap().dev()
    );
    let path = root.path().join("source");
    let bytes = vec![3; 3 * 65536];
    fs::write(&path, &bytes).unwrap();
    let mut artifact = verify_opened_artifact(&path, digest(&bytes), bytes.len() as u64).unwrap();
    let sealed = artifact
        .seal(destination.path(), OsStr::new("kernel"))
        .unwrap();
    assert_eq!(fs::read(sealed.path()).unwrap(), bytes);
    assert_eq!(
        fs::metadata(sealed.path()).unwrap().permissions().mode() & 0o777,
        0o400
    );
    fs::write(path, b"changed").unwrap();
    assert_eq!(fs::read(sealed.path()).unwrap(), bytes);
    assert!(artifact
        .seal(destination.path(), OsStr::new("changed"))
        .is_err());
    assert!(!destination.path().join("changed").exists());
}
