//! Trusted daemon configuration. The manifest and its siblings are provisioned by the host.
use anyhow::{ensure, Context, Result};
use atomium_vm_proto::{
    artifact::{verify_opened_artifact, verify_while_active, SealedArtifact},
    DiskAttachmentSpec, DiskRole, ImageSpec, VmMode, VmRole, VmSpec,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Clone)]
pub enum BackendConfig {
    MacOsSeatbelt,
    L3LinuxVm(L3VmConfig),
    UnsandboxedDev,
}

#[derive(Clone)]
pub struct L3VmConfig {
    manifest: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    helper: String,
    kernel: String,
    initrd: String,
    guestd: String,
    tools: Option<String>,
}

impl L3VmConfig {
    pub fn from_manifest(manifest: PathBuf) -> Self {
        Self { manifest }
    }

    fn read(&self) -> Result<(Manifest, String)> {
        let parent = self.manifest.parent().context("missing manifest parent")?;
        let dir = fs::symlink_metadata(parent)?;
        ensure!(
            dir.is_dir()
                && dir.mode() & 0o022 == 0
                && [0, unsafe { libc::geteuid() }].contains(&dir.uid()),
            "untrusted manifest directory"
        );
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.manifest)?;
        let meta = f.metadata()?;
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.mode() & 0o7022 == 0
                && [0, unsafe { libc::geteuid() }].contains(&meta.uid()),
            "untrusted manifest"
        );
        let mut bytes = Vec::new();
        f.take(4097).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4096, "manifest too large");
        let manifest: Manifest = serde_json::from_slice(&bytes)?;
        for hash in [
            &manifest.kernel,
            &manifest.initrd,
            &manifest.guestd,
            &manifest.helper,
        ]
        .into_iter()
        .chain(manifest.tools.iter())
        {
            decode_digest(hash)?;
        }
        Ok((manifest, format!("{:x}", Sha256::digest(&bytes))))
    }

    pub fn identity(&self) -> Result<String> {
        let (m, identity) = self.read()?;
        let root = self.manifest.parent().expect("manifest parent");
        for (name, hash) in [
            ("Image", &m.kernel),
            ("initrd.gz", &m.initrd),
            ("guestd", &m.guestd),
            ("atomium-vm-host", &m.helper),
        ]
        .into_iter()
        .chain(m.tools.as_ref().map(|h| ("tools.img", h)))
        {
            verify_opened_artifact(&root.join(name), decode_digest(hash)?, 1 << 30)?;
        }
        Ok(identity)
    }

    /// Positive and negative controls use the same provisioned guestd without modifying it.
    pub fn check_digest_rejection(&self) -> Result<()> {
        let (manifest, _) = self.read()?;
        let guestd = self.manifest.with_file_name("guestd");
        let mut digest = decode_digest(&manifest.guestd)?;
        verify_opened_artifact(&guestd, digest, 256 << 20)?;
        digest[0] ^= 1;
        match verify_opened_artifact(&guestd, digest, 256 << 20) {
            Err(error)
                if error.kind() == io::ErrorKind::InvalidData
                    && error.to_string() == "artifact checksum mismatch" =>
            {
                Ok(())
            }
            _ => anyhow::bail!("digest rejection unverified"),
        }
    }

    pub fn artifact_disk_budget(&self) -> Result<u64> {
        let (manifest, _) = self.read()?;
        let root = self.manifest.parent().expect("validated manifest parent");
        let mut bytes = 0u64;
        for name in ["atomium-vm-host", "Image", "initrd.gz"]
            .into_iter()
            .chain(manifest.tools.as_ref().map(|_| "tools.img"))
        {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(root.join(name))?;
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.nlink() == 1 && meta.len() <= 1 << 30,
                "invalid artifact size"
            );
            bytes = bytes
                .checked_add(meta.len())
                .context("artifact size overflow")?;
        }
        // The helper seals kernel/initrd/tools into its own immutable cache too.
        Ok(bytes.saturating_mul(2))
    }

    pub fn prepare(
        &self,
        private: &Path,
        generation: u64,
        expected_manifest: &str,
        role: VmRole,
        active: impl Fn() -> io::Result<()>,
    ) -> Result<L3Media> {
        self.prepare_media(private, generation, expected_manifest, role, None, active)
    }

    pub fn prepare_extract(
        &self,
        private: &Path,
        generation: u64,
        expected_manifest: &str,
        original_disk_generation: u64,
        active: impl Fn() -> io::Result<()>,
    ) -> Result<L3Media> {
        self.prepare_media(
            private,
            generation,
            expected_manifest,
            VmRole::Extract,
            Some(original_disk_generation),
            active,
        )
    }

    fn prepare_media(
        &self,
        private: &Path,
        generation: u64,
        expected_manifest: &str,
        role: VmRole,
        retained: Option<u64>,
        active: impl Fn() -> io::Result<()>,
    ) -> Result<L3Media> {
        ensure!(cfg!(target_os = "macos"), "VZ unavailable");
        let (manifest, identity) = self.read()?;
        ensure!(identity == expected_manifest, "manifest changed");
        let parent = self.manifest.parent().expect("validated manifest parent");
        ensure!(
            (role == VmRole::Extract) == retained.is_some() && !role.is_browser(),
            "invalid VM role"
        );
        // Reserve the full copy cost even when APFS can clone: cross-volume sealing remains supported.
        check_workspace_capacity(
            private,
            (8 << 30)
                + self.artifact_disk_budget()?
                + if retained.is_some() {
                    0
                } else {
                    (1 << 30) + (32 << 20)
                },
        )?;
        let mut pins = Vec::new();
        let mut seal = |name: &str, hash: &str| -> Result<ImageSpec> {
            let mut image =
                verify_while_active(&parent.join(name), decode_digest(hash)?, 1 << 30, &active)?;
            let pin = image.seal_while_active(private, name.as_ref(), &active)?;
            let spec = ImageSpec {
                path: pin.path().into(),
                sha256: hash.to_owned(),
            };
            pins.push(pin);
            Ok(spec)
        };
        let helper = seal("atomium-vm-host", &manifest.helper)?.path;
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o500))?;
        let mut check = Command::new("/usr/bin/codesign");
        check
            .current_dir(private)
            .env_clear()
            .args(["--verify", "--strict", "atomium-vm-host"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        ensure!(
            atomium_vm_proto::rights::with_spawn_guard(|| check.spawn())?
                .wait()?
                .success(),
            "helper signature rejected"
        );
        let mut display = Command::new("/usr/bin/codesign");
        display
            .current_dir(private)
            .env_clear()
            .args([
                "--display",
                "--entitlements",
                "-",
                "--xml",
                "atomium-vm-host",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped());
        let signature =
            atomium_vm_proto::rights::with_spawn_guard(|| display.spawn())?.wait_with_output()?;
        ensure!(
            signature.status.success() && signature.stdout.len() <= 16384,
            "invalid helper entitlements"
        );
        let mut convert = Command::new("/usr/bin/plutil");
        convert
            .env_clear()
            .args(["-convert", "json", "-o", "-", "--", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = atomium_vm_proto::rights::with_spawn_guard(|| convert.spawn())?;
        child
            .stdin
            .take()
            .expect("plutil pipe")
            .write_all(&signature.stdout)?;
        let plist = child.wait_with_output()?;
        ensure!(
            plist.status.success()
                && serde_json::from_slice::<serde_json::Value>(&plist.stdout)?
                    == serde_json::json!({"com.apple.security.virtualization":true}),
            "unexpected helper entitlements"
        );
        let kernel = seal("Image", &manifest.kernel)?;
        let initrd = seal("initrd.gz", &manifest.initrd)?;
        // The pinned initrd is the trusted binding between this release and its PID 1.
        verify_while_active(
            &parent.join("guestd"),
            decode_digest(&manifest.guestd)?,
            256 << 20,
            &active,
        )?;
        if let Some(disk_generation) = retained {
            return Ok(L3Media {
                helper,
                pins,
                spec: VmSpec {
                    role,
                    mode: VmMode::ReadOnlyExtract,
                    generation,
                    kernel,
                    initrd,
                    disks: vec![DiskAttachmentSpec {
                        role: DiskRole::Workspace,
                        path: private.join("workspace.ext4"),
                        read_only: true,
                        initialize: false,
                        generation: disk_generation,
                        sha256: None,
                    }],
                },
            });
        }
        let tools = manifest
            .tools
            .map(|hash| seal("tools.img", &hash))
            .transpose()?;
        let mut disks = Vec::new();
        for (name, role, bytes) in [
            ("workspace.ext4", DiskRole::Workspace, 1 << 30),
            ("overlay", DiskRole::Overlay, 16 << 20),
            ("home", DiskRole::Home, 16 << 20),
        ] {
            active()?;
            let path = private.join(name);
            let f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            f.set_len(bytes)?;
            disks.push(DiskAttachmentSpec {
                role,
                path,
                read_only: false,
                generation,
                initialize: role == DiskRole::Workspace,
                sha256: None,
            });
        }
        if let Some(image) = tools {
            disks.push(DiskAttachmentSpec {
                role: DiskRole::Tools,
                path: image.path,
                read_only: true,
                generation,
                initialize: false,
                sha256: Some(image.sha256),
            });
        }
        Ok(L3Media {
            helper,
            spec: VmSpec {
                role,
                mode: VmMode::Run,
                generation,
                kernel,
                initrd,
                disks,
            },
            pins,
        })
    }
}

#[derive(Debug)]
pub struct InsufficientWorkspaceCapacity;
impl std::fmt::Display for InsufficientWorkspaceCapacity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("insufficient workspace disk capacity")
    }
}
impl std::error::Error for InsufficientWorkspaceCapacity {}

pub fn check_workspace_capacity(root: &Path, required: u64) -> Result<()> {
    let mut usage = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    use std::os::fd::AsRawFd;
    let directory = File::open(root)?;
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), usage.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let usage = unsafe { usage.assume_init() };
    if u128::from(usage.f_bavail) * u128::from(usage.f_frsize) < u128::from(required) {
        return Err(InsufficientWorkspaceCapacity.into());
    }
    Ok(())
}

pub struct L3Media {
    pub helper: PathBuf,
    pub spec: VmSpec,
    pins: Vec<SealedArtifact>,
}
impl L3Media {
    /// Directory cleanup is owned by the daemon lease after boot, including across restart.
    pub fn transfer_to_lease(self) -> (PathBuf, VmSpec) {
        for pin in self.pins {
            pin.retain();
        }
        (self.helper, self.spec)
    }
}
fn decode_digest(value: &str) -> Result<[u8; 32]> {
    hex::decode(value)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid manifest digest"))
}
pub fn daemon_image_digest() -> Result<String> {
    static DIGEST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(digest) = DIGEST.get() {
        return Ok(digest.clone());
    }
    let mut h = Sha256::new();
    io::copy(&mut File::open(std::env::current_exe()?)?, &mut h)?;
    Ok(DIGEST.get_or_init(|| format!("{:x}", h.finalize())).clone())
}
