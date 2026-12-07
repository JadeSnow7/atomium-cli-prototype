//! Opt-in real VZ acceptance. Inputs are a signed helper and two pinned fixture
//! digests. All mutable media are freshly created inside the test's private root.
#![cfg(target_os = "macos")]
use atomium_vm_proto::{
    artifact::{verify_opened_artifact, SealedArtifact},
    rights::{receive, send, with_spawn_guard},
    workspace::{decode_into, encode_from},
    *,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
const DISK_GEN: u64 = 41;
fn error(msg: &'static str) -> io::Error {
    io::Error::other(msg)
}
fn env_path(k: &str) -> PathBuf {
    PathBuf::from(env::var_os(k).expect("live fixture path required"))
}
fn new_private(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}
fn digest(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}
fn stage(
    name: &str,
    hash_key: &str,
    root: &Path,
    dst: &Path,
) -> io::Result<(ImageSpec, SealedArtifact)> {
    let sha = env::var(hash_key).expect("pinned fixture digest required");
    let mut v = verify_opened_artifact(
        &root.join(name),
        hex::decode(&sha).unwrap().try_into().unwrap(),
        256 << 20,
    )?;
    let sealed = v.seal(dst, name.as_ref())?;
    Ok((
        ImageSpec {
            path: sealed.path().into(),
            sha256: sha,
        },
        sealed,
    ))
}
fn xpcs() -> io::Result<BTreeSet<u32>> {
    let p = Command::new("/usr/bin/pgrep")
        .args([
            "-f",
            "^(.*/)?com[.]apple[.]Virtualization[.]VirtualMachine( |$)",
        ])
        .output()?;
    if !matches!(p.status.code(), Some(0 | 1)) {
        return Err(error("pgrep failed"));
    }
    Ok(String::from_utf8(p.stdout)
        .unwrap()
        .lines()
        .map(|s| s.parse().unwrap())
        .collect())
}
fn until<T>(timeout: Duration, mut f: impl FnMut() -> io::Result<Option<T>>) -> io::Result<T> {
    let end = Instant::now() + timeout;
    loop {
        if let Some(t) = f()? {
            return Ok(t);
        }
        if Instant::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(30))
    }
}
fn wait_read(s: &UnixStream) -> io::Result<()> {
    let mut p = libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    match unsafe { libc::poll(&mut p, 1, 15000) } {
        0 => Err(io::ErrorKind::TimedOut.into()),
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}
struct Host {
    child: Child,
    socket: UnixStream,
    generation: u64,
    next_id: u64,
}
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        if until(Duration::from_secs(5), || self.child.try_wait()).is_err() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
impl Host {
    fn spawn(generation: u64) -> io::Result<Self> {
        let (socket, child_fd) = UnixStream::pair()?;
        let raw = child_fd.as_raw_fd();
        let mut cmd = Command::new(env_path("L3_HELPER"));
        cmd.process_group(0)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(raw, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
        };
        let child = with_spawn_guard(|| cmd.spawn())?;
        drop(child_fd);
        Ok(Self {
            child,
            socket,
            generation,
            next_id: 0,
        })
    }
    fn request(
        &mut self,
        m: HostToHelper,
    ) -> io::Result<(HelperToHost, Option<std::os::fd::OwnedFd>)> {
        send(&mut self.socket, self.generation, &m, None)?;
        wait_read(&self.socket)?;
        receive(&mut self.socket, self.generation)
    }
    fn open(&mut self, purpose: Purpose) -> io::Result<(UnixStream, u64)> {
        self.next_id += 1;
        let id = self.next_id;
        let (reply, fd) = self.request(HostToHelper::Open {
            conn_id: id,
            purpose,
        })?;
        if reply == HelperToHost::Rejected {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        if reply
            != (HelperToHost::Connected {
                conn_id: id,
                purpose,
            })
        {
            return Err(error("unexpected open reply"));
        }
        let stream = UnixStream::from(fd.ok_or_else(|| error("missing fd"))?);
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        Ok((stream, id))
    }
    fn release(&mut self, stream: UnixStream, id: u64) -> io::Result<()> {
        drop(stream);
        if self.request(HostToHelper::Release { conn_id: id })?.0
            != (HelperToHost::Released { conn_id: id })
        {
            return Err(error("connection release failed"));
        }
        Ok(())
    }
    fn guest(&mut self, req: HostToGuest) -> io::Result<GuestToHost> {
        let run_exec = matches!(req, HostToGuest::RunExec { .. });
        let browser = matches!(req, HostToGuest::BrowserM0 { .. });
        let (mut stream, id) = self.open(Purpose::Control)?;
        if browser {
            stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        }
        write_frame(&mut stream, self.generation, &req)?;
        let reply = loop {
            let frame = read_frame(&mut stream, self.generation)?;
            if run_exec && matches!(frame, GuestToHost::Output { .. }) {
                continue;
            }
            break frame;
        };
        self.release(stream, id)?;
        Ok(reply)
    }
    fn ready(&mut self, spec: VmSpec) -> io::Result<()> {
        eprintln!("booting {:?}", spec.mode);
        if self.request(HostToHelper::Boot { spec })?.0 != HelperToHost::Started {
            return Err(error("helper rejected boot"));
        }
        until(Duration::from_secs(12), || {
            match self.guest(HostToGuest::Ping) {
                Ok(GuestToHost::Pong) => Ok(Some(())),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(None),
                Err(e) => Err(e),
                _ => Err(error("ping mismatch")),
            }
        })
    }
    fn import(&mut self, path: &Path) -> io::Result<String> {
        let (mut stream, id) = self.open(Purpose::Storage)?;
        write_frame(&mut stream, self.generation, &HostToGuest::ImportStream)?;
        let sha256 = encode_from(&mut stream, path)?;
        assert_eq!(
            read_frame::<GuestToHost>(&mut stream, self.generation)?,
            GuestToHost::StreamComplete {
                sha256: sha256.clone()
            }
        );
        self.release(stream, id)?;
        Ok(sha256)
    }
    fn export(&mut self, path: &Path) -> io::Result<String> {
        let (mut stream, id) = self.open(Purpose::Storage)?;
        write_frame(&mut stream, self.generation, &HostToGuest::ExportStream)?;
        let sha256 = decode_into(&mut stream, path)?;
        assert_eq!(
            read_frame::<GuestToHost>(&mut stream, self.generation)?,
            GuestToHost::StreamComplete {
                sha256: sha256.clone()
            }
        );
        self.release(stream, id)?;
        Ok(sha256)
    }
    fn stop(&mut self, baseline: &BTreeSet<u32>, eof: bool) -> io::Result<()> {
        let live = xpcs()?;
        if live.difference(baseline).count() != 1 {
            return Err(error("VM exit identity ambiguous"));
        }
        if eof {
            self.socket.shutdown(std::net::Shutdown::Both)?
        } else {
            if self.request(HostToHelper::Stop)?.0 != HelperToHost::Stopped {
                return Err(error("VM stop rejected"));
            }
        }
        if !until(Duration::from_secs(5), || self.child.try_wait())?.success() {
            return Err(error("helper exit failed"));
        }
        let group = self.child.id() as i32;
        until(Duration::from_secs(5), || {
            let result = unsafe { libc::kill(-group, 0) };
            if result < 0 {
                let errno = io::Error::last_os_error().raw_os_error();
                if errno == Some(libc::ESRCH) {
                    return Ok(Some(()));
                }
                return Err(io::Error::last_os_error());
            }
            Ok(None)
        })?;
        until(Duration::from_secs(5), || {
            Ok((xpcs()? == *baseline).then_some(()))
        })?;
        Ok(())
    }
}
#[test]
#[ignore = "requires pinned Linux image, private synthetic disk and signed VZ helper"]
fn production_boot_handoff_freeze_and_rescue() -> io::Result<()> {
    let root = env_path("L3_FIXTURE");
    let dest = root.join(format!("vm-{}", std::process::id()));
    new_private(&dest)?;
    let baseline = xpcs()?;
    let (kernel, _k) = stage("Image", "L3_KERNEL_SHA256", &root, &dest)?;
    let (initrd, _r) = stage("initrd.gz", "L3_INITRD_SHA256", &root, &dest)?;
    let disk = dest.join("workspace.ext4");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&disk)?
        .set_len(64 << 20)?;
    let mut spec = VmSpec {
        role: atomium_vm_proto::VmRole::Probe,
        mode: VmMode::Run,
        generation: DISK_GEN,
        kernel,
        initrd,
        disks: vec![DiskAttachmentSpec {
            role: DiskRole::Workspace,
            path: disk.clone(),
            read_only: false,
            generation: DISK_GEN,
            initialize: true,
            sha256: None,
        }],
    };
    let mut corrupt = spec.clone();
    corrupt.kernel.sha256 = "00".repeat(32);
    let mut bad = Host::spawn(DISK_GEN)?;
    assert_eq!(
        bad.request(HostToHelper::Boot { spec: corrupt })?.0,
        HelperToHost::Rejected
    );
    drop(bad);
    let mut bad = Host::spawn(DISK_GEN)?;
    let mut changed = serde_json::to_value(&spec).unwrap();
    let mut random = [0; 24];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let marker = hex::encode(random);
    let argv = Command::new("/bin/ps")
        .args(["-p", &bad.child.id().to_string(), "-o", "command="])
        .output()?;
    assert!(argv.status.success());
    assert!(!argv
        .stdout
        .windows(marker.len())
        .any(|x| x == marker.as_bytes()));
    changed["networkDevices"] = serde_json::json!([marker]);
    let boot = serde_json::json!({"type":"boot","spec":changed});
    // Synthetic malformed input only. Production fd 3 paths always use rights::send/receive.
    write_frame(&mut bad.socket, DISK_GEN, &boot)?;
    wait_read(&bad.socket)?;
    match receive::<HelperToHost>(&mut bad.socket, DISK_GEN) {
        Ok((HelperToHost::Rejected, None)) => (),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) => {}
        _ => panic!("unsafe config accepted"),
    }
    until(Duration::from_secs(5), || bad.child.try_wait())?;
    let mut diagnostics = Vec::new();
    bad.child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut diagnostics)?;
    bad.child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut diagnostics)?;
    assert!(!diagnostics
        .windows(marker.len())
        .any(|x| x == marker.as_bytes()));
    drop(bad);
    assert_eq!(baseline, xpcs()?);
    let mut host = Host::spawn(DISK_GEN)?;
    host.ready(spec.clone())?;
    let mount = |initialize| HostToGuest::MountWorkspace {
        disk_generation: DISK_GEN,
        initialize,
    };
    assert_eq!(
        host.guest(HostToGuest::MountWorkspace {
            disk_generation: 42,
            initialize: true
        })?,
        GuestToHost::Rejected
    );
    assert_eq!(
        host.guest(mount(true))?,
        GuestToHost::StorageReady { read_only: false }
    );
    let src = dest.join("source");
    new_private(&src)?;
    fs::write(src.join("sample"), b"synthetic workspace contents")?;
    fs::set_permissions(src.join("sample"), fs::Permissions::from_mode(0o600))?;
    // Run the actual musl library test executables in the candidate guest.
    // This also exercises Linux kernel-delivered MSG_CTRUNC independently of Darwin.
    let suites = ["atomium_vm_proto", "atomium_guestd"];
    for suite in suites {
        fs::copy(root.join("linux-tests").join(suite), src.join(suite))?;
        assert_eq!(
            fs::metadata(src.join(suite))?.permissions().mode() & 0o7777,
            0o700
        );
    }
    let hash = host.import(&src)?;
    for suite in suites {
        assert_eq!(
            host.guest(HostToGuest::RunExec {
                env: Default::default(),
                argv: vec![format!("./{suite}"), "--test-threads=1".into()]
            })?,
            GuestToHost::Exit { status: 0 },
            "Linux suite {suite}"
        );
    }
    assert_eq!(
        host.guest(HostToGuest::RunProbe)?,
        GuestToHost::Probe {
            uid: 1000,
            gid: 1000,
            vsock_errno: 1
        }
    );
    assert_eq!(
        host.guest(HostToGuest::RunExec {
            env: Default::default(),
            argv: vec!["/bin/busybox".into(), "true".into()]
        })?,
        GuestToHost::Exit { status: 0 }
    );
    let frozen = dest.join("frozen");
    new_private(&frozen)?;
    assert_eq!(host.export(&frozen)?, hash);
    assert_eq!(
        fs::metadata(frozen.join("sample"))?.permissions().mode() & 0o7777,
        0o600
    );
    for suite in suites {
        assert_eq!(
            fs::metadata(frozen.join(suite))?.permissions().mode() & 0o7777,
            0o700
        );
    }
    host.stop(&baseline, true)?;
    drop(host);
    let prior = digest(&disk)?;
    // Present the same nonempty disk with an explicit format permit. The guest
    // must inspect the disk itself even when host-side metadata says 'new'.
    let mut host = Host::spawn(DISK_GEN)?;
    host.ready(spec.clone())?;
    assert_eq!(host.guest(mount(true))?, GuestToHost::Rejected);
    host.stop(&baseline, false)?;
    drop(host);
    assert_eq!(prior, digest(&disk)?);
    spec.generation += 1;
    spec.mode = VmMode::ReadOnlyExtract;
    spec.role = atomium_vm_proto::VmRole::Extract;
    spec.disks[0].read_only = true;
    spec.disks[0].initialize = false;
    let mut host = Host::spawn(spec.generation)?;
    host.ready(spec.clone())?;
    assert_eq!(host.guest(mount(true))?, GuestToHost::Rejected);
    assert_eq!(
        host.guest(mount(false))?,
        GuestToHost::StorageReady { read_only: true }
    );
    assert_eq!(
        host.guest(HostToGuest::InspectStorage)?,
        GuestToHost::StorageStatus {
            root_read_only: true,
            block_read_only: true,
            mount_read_only: true,
            noload: true,
            write_errno: 30
        }
    );
    assert_eq!(host.guest(HostToGuest::RunProbe)?, GuestToHost::Rejected);
    let rescued = dest.join("rescued");
    new_private(&rescued)?;
    assert_eq!(host.export(&rescued)?, hash);
    assert_eq!(
        fs::metadata(rescued.join("sample"))?.permissions().mode() & 0o7777,
        0o600
    );
    for suite in suites {
        assert_eq!(
            fs::metadata(rescued.join(suite))?.permissions().mode() & 0o7777,
            0o700
        );
    }
    assert_eq!(
        fs::read(rescued.join("sample"))?,
        fs::read(src.join("sample"))?
    );
    host.stop(&baseline, false)?;
    drop(host);
    assert_eq!(prior, digest(&disk)?);
    parent_exit(&spec, &baseline)?;
    eprintln!("Linux suites passed; uid/gid=1000 vsock=EPERM; extract write=EROFS; workspace SHA-256 {hash}; retained disk unchanged; EOF and independent parent-exit witnesses passed");
    drop((_k, _r));
    fs::remove_dir_all(dest)?;
    Ok(())
}
// Keep an extra copy of the parent's fd 3 endpoint open in the grandparent.
// This distinguishes NOTE_EXIT from IPC EOF.
fn parent_exit(spec: &VmSpec, baseline: &BTreeSet<u32>) -> io::Result<()> {
    use std::{ffi::CString, io::Write, os::unix::ffi::OsStrExt};
    let bin = CString::new(env_path("L3_HELPER").as_os_str().as_bytes())?;
    let (socket, helper_fd) = UnixStream::pair()?;
    let (mut report, sentinel) = UnixStream::pair()?;
    // Fork from this test's single controlling thread under the production spawn
    // guard. The intermediate process only executes async-signal-safe syscalls.
    let guard = rights::spawn_fd_lock();
    let parent = unsafe { libc::fork() };
    if parent < 0 {
        return Err(io::Error::last_os_error());
    }
    if parent == 0 {
        unsafe {
            libc::close(report.as_raw_fd());
            let child = libc::fork();
            if child == 0 {
                libc::dup2(helper_fd.as_raw_fd(), 3);
                libc::fcntl(3, libc::F_SETFD, 0);
                let args = [bin.as_ptr(), std::ptr::null()];
                let env = [std::ptr::null()];
                libc::execve(bin.as_ptr(), args.as_ptr(), env.as_ptr());
                libc::_exit(126)
            }
            let pid = child.to_be_bytes();
            libc::write(sentinel.as_raw_fd(), pid.as_ptr().cast(), 4);
            let mut token = 0u8;
            libc::read(
                sentinel.as_raw_fd(),
                std::ptr::addr_of_mut!(token).cast(),
                1,
            );
            libc::_exit(0)
        }
    }
    drop(guard);
    drop((helper_fd, sentinel));
    let mut bytes = [0; 4];
    report.read_exact(&mut bytes)?;
    let child = i32::from_be_bytes(bytes);
    assert!(child > 1);
    let mut socket = socket;
    send(
        &mut socket,
        spec.generation,
        &HostToHelper::Boot { spec: spec.clone() },
        None,
    )?;
    wait_read(&socket)?;
    assert_eq!(
        receive::<HelperToHost>(&mut socket, spec.generation)?.0,
        HelperToHost::Started
    );
    assert_eq!(xpcs()?.difference(baseline).count(), 1);
    // Only the intermediate parent exits; socket remains retained and connected.
    report.write_all(&[1])?;
    assert_eq!(
        unsafe { libc::waitpid(parent, std::ptr::null_mut(), 0) },
        parent
    );
    until(Duration::from_secs(5), || {
        Ok((unsafe { libc::kill(child, 0) } < 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            && xpcs()? == *baseline)
            .then_some(()))
    })?;
    drop(socket);
    Ok(())
}

#[test]
#[ignore = "requires signed helper and locked browser image on physical Apple Silicon"]
fn browser_m0_cold_start_and_sandbox() -> io::Result<()> {
    measure_browser_m0(10)
}

#[test]
#[ignore = "requires signed helper and locked browser image on physical Apple Silicon"]
fn browser_m0_smoke() -> io::Result<()> {
    measure_browser_m0(1)
}

fn measure_browser_m0(expected_samples: usize) -> io::Result<()> {
    use serde_json::json;
    let root = env_path("L3_FIXTURE");
    let browser_path = env_path("L3_BROWSER_ROOTFS");
    let report_path = env_path("L3_BROWSER_REPORT");
    let baseline = xpcs()?;
    let mut rounds = Vec::new();
    let mut failure = None;
    let mut debug_stages = Vec::new();
    let smoke = expected_samples == 1;
    for round in 0..expected_samples {
        let measured = (|| -> io::Result<serde_json::Value> {
            let private = root.join(format!("browser-round-{round}"));
            new_private(&private)?;
            let start = Instant::now();
            let mut artifact_timings = serde_json::Map::new();
            let mut timed_stage = |name: &str,
                                   hash_key: &str|
             -> io::Result<(ImageSpec, SealedArtifact)> {
                let hash = env::var(hash_key).map_err(io::Error::other)?;
                let began = Instant::now();
                let mut artifact = verify_opened_artifact(
                    &root.join(name),
                    hex::decode(&hash)
                        .map_err(io::Error::other)?
                        .try_into()
                        .map_err(|_| error("invalid fixture digest"))?,
                    256 << 20,
                )?;
                let verified_ms = began.elapsed().as_secs_f64() * 1000.0;
                let sealing = Instant::now();
                let pin = artifact.seal(&private, name.as_ref())?;
                artifact_timings.insert(name.into(), json!({"verify_ms": verified_ms, "seal_ms": sealing.elapsed().as_secs_f64() * 1000.0}));
                Ok((
                    ImageSpec {
                        path: pin.path().into(),
                        sha256: hash,
                    },
                    pin,
                ))
            };
            let (kernel, _kernel_pin) = timed_stage("Image", "L3_KERNEL_SHA256")?;
            let (initrd, _initrd_pin) = timed_stage("initrd.gz", "L3_INITRD_SHA256")?;
            let rootfs_verify = Instant::now();
            let hash = env::var("L3_BROWSER_SHA256").map_err(io::Error::other)?;
            let mut browser = verify_opened_artifact(
                &browser_path,
                hex::decode(&hash)
                    .map_err(io::Error::other)?
                    .try_into()
                    .map_err(|_| error("invalid browser digest"))?,
                240 << 20,
            )?;
            let rootfs_verify_ms = rootfs_verify.elapsed().as_secs_f64() * 1000.0;
            let rootfs_seal = Instant::now();
            let pin = browser.seal(&private, std::ffi::OsStr::new("browser-rootfs.img"))?;
            artifact_timings.insert("browser-rootfs.img".into(), json!({"verify_ms": rootfs_verify_ms, "seal_ms": rootfs_seal.elapsed().as_secs_f64() * 1000.0}));
            let disk = private.join("workspace.ext4");
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&disk)?
                .set_len(64 << 20)?;
            let spec = VmSpec {
                role: VmRole::BrowserThin,
                mode: VmMode::Run,
                generation: DISK_GEN,
                kernel,
                initrd,
                disks: vec![
                    DiskAttachmentSpec {
                        role: DiskRole::Workspace,
                        path: disk.clone(),
                        read_only: false,
                        generation: DISK_GEN,
                        initialize: false,
                        sha256: None,
                    },
                    DiskAttachmentSpec {
                        role: DiskRole::Rootfs,
                        path: pin.path().into(),
                        read_only: true,
                        generation: DISK_GEN,
                        initialize: false,
                        sha256: Some(hash),
                    },
                ],
            };
            let sealed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let mut host = Host::spawn(DISK_GEN)?;
            host.ready(spec)?;
            let vm_ready_ms = start.elapsed().as_secs_f64() * 1000.0;
            // Smoke diagnostics add host observation latency before Chromium starts.
            // Full ten-round runs retain the original startup and RSS sequence.
            let boot_xpc = if smoke {
                let live = xpcs()?;
                let added = live.difference(&baseline).copied().collect::<Vec<_>>();
                if added.len() != 1 {
                    return Err(error("boot XPC identity ambiguous"));
                }
                let pid = added[0];
                let files = Command::new("/usr/sbin/lsof")
                    .args(["-n", "-P", "-p", &pid.to_string(), "-Fn"])
                    .output()?;
                if !files.status.success()
                    || !String::from_utf8_lossy(&files.stdout)
                        .lines()
                        .any(|line| line == format!("n{}", disk.display()))
                {
                    return Err(error("boot XPC does not hold this round workspace"));
                }
                let stats = Command::new("/bin/ps")
                    .args(["-p", &pid.to_string(), "-o", "rss="])
                    .output()?;
                if !stats.status.success() {
                    return Err(error("boot XPC RSS observation failed"));
                }
                let rss_kib: u64 = String::from_utf8(stats.stdout)
                    .map_err(io::Error::other)?
                    .trim()
                    .parse()
                    .map_err(io::Error::other)?;
                Some((pid, rss_kib))
            } else {
                None
            };
            debug_stages.push(json!({"round":round+1,"host_sealed_ms":sealed_ms,"vm_ready_ms":vm_ready_ms,"cdp_ready_ms":null}));
            let (mut stream, id) = host.open(Purpose::Control)?;
            stream.set_read_timeout(Some(Duration::from_secs(50)))?;
            write_frame(
                &mut stream,
                DISK_GEN,
                &HostToGuest::BrowserM0 { deny_userns: false },
            )?;
            match read_frame::<GuestToHost>(&mut stream, DISK_GEN)? {
                GuestToHost::BrowserM0Ready => (),
                GuestToHost::BrowserM0Result { report } => {
                    return Err(io::Error::other(format!(
                        "Chromium readiness failed: {report}"
                    )))
                }
                _ => return Err(error("unexpected Chromium readiness frame")),
            }
            let cold_ms = start.elapsed().as_secs_f64() * 1000.0;
            debug_stages.last_mut().expect("round stage exists")["cdp_ready_ms"] = json!(cold_ms);
            match read_frame::<GuestToHost>(&mut stream, DISK_GEN)? {
                GuestToHost::BrowserM0Result { report }
                    if report["phase"] == "idle_ready" && report["page_url"] == "about:blank" => {}
                GuestToHost::BrowserM0Result { report } => {
                    return Err(io::Error::other(format!(
                        "blank-page idle setup failed: {report}"
                    )))
                }
                _ => return Err(error("blank-page idle setup response missing")),
            }
            let observe = |stream: &mut UnixStream| -> io::Result<serde_json::Value> {
                write_frame(stream, DISK_GEN, &HostToGuest::BrowserM0Observe)?;
                match read_frame::<GuestToHost>(stream, DISK_GEN)? {
                    GuestToHost::BrowserM0Result { report }
                        if report["browser_alive"] == true
                            && report["renderer_count"].as_u64().unwrap_or(0) > 0
                            && report["page_url"] == "about:blank" =>
                    {
                        Ok(report)
                    }
                    _ => Err(error("browser/renderer liveness observation failed")),
                }
            };
            let before_idle = observe(&mut stream)?;
            thread::sleep(Duration::from_secs(30));
            let live = xpcs()?;
            let added = live.difference(&baseline).copied().collect::<Vec<_>>();
            if added.len() != 1 {
                return Err(error("browser XPC identity ambiguous"));
            }
            let pid = added[0];
            if boot_xpc.is_some_and(|(boot_pid, _)| boot_pid != pid) {
                return Err(error("boot and idle XPC identity changed"));
            }
            let files = Command::new("/usr/sbin/lsof")
                .args(["-n", "-P", "-p", &pid.to_string(), "-Fn"])
                .output()?;
            if !files.status.success()
                || !String::from_utf8_lossy(&files.stdout)
                    .lines()
                    .any(|l| l == format!("n{}", disk.display()))
            {
                return Err(error("XPC does not hold this round workspace"));
            }
            let stats = Command::new("/bin/ps")
                .args(["-p", &pid.to_string(), "-o", "rss=,lstart="])
                .output()?;
            if !stats.status.success() {
                return Err(error("XPC RSS observation failed"));
            }
            let stats = String::from_utf8(stats.stdout).map_err(io::Error::other)?;
            let rss_kib: u64 = stats
                .split_whitespace()
                .next()
                .ok_or_else(|| error("XPC RSS missing"))?
                .parse()
                .map_err(io::Error::other)?;
            let after_idle = observe(&mut stream)?;
            debug_stages.last_mut().expect("round stage exists")["about_blank_idle_rss_kib"] =
                json!(rss_kib);
            write_frame(&mut stream, DISK_GEN, &HostToGuest::BrowserM0MeasureFonts)?;
            let mut png = String::new();
            let sandbox = loop {
                match read_frame::<GuestToHost>(&mut stream, DISK_GEN)? {
                    GuestToHost::Output { line, .. } if line.starts_with("png:") => {
                        png.push_str(&line[4..])
                    }
                    GuestToHost::BrowserM0Result { report } => break report,
                    other => {
                        return Err(io::Error::other(format!(
                            "unexpected browser observation: {other:?}"
                        )))
                    }
                }
            };
            if sandbox.get("failure").is_some() {
                return Err(io::Error::other(sandbox.to_string()));
            }
            let mut userns_negative = None;
            if round % 2 == 0 {
                write_frame(&mut stream, DISK_GEN, &HostToGuest::BrowserM0Finish)?;
                if read_frame::<GuestToHost>(&mut stream, DISK_GEN)?
                    != (GuestToHost::Exit { status: 0 })
                {
                    return Err(error("browser probe cleanup failed"));
                }
                host.release(stream, id)?;
                if round == 0 {
                    let negative = host.guest(HostToGuest::BrowserM0 { deny_userns: true })?;
                    match negative {
                        GuestToHost::BrowserM0Result { report }
                            if report["denied_userns"] == true
                                && report["chromium_sandbox_diagnostic"] == true
                                && report["readiness_emitted"] == false
                                && report["self_exited"] == true =>
                        {
                            userns_negative = Some(report)
                        }
                        _ => return Err(error("UserNS negative control failed")),
                    }
                }
                host.stop(&baseline, false)?;
            } else {
                // Last handshake proves the browser tree is live when helper IPC is lost.
                host.stop(&baseline, true)?;
                drop(stream);
            }
            fs::write(
                report_path.with_file_name(format!("font-round-{round}.png.base64")),
                png,
            )?;
            Ok(
                json!({"round":round+1,"cold_ms":cold_ms,"idle_rss_kib":rss_kib,"idle_page":"about:blank","artifact_timings_ms":artifact_timings,"smoke_boot_xpc":boot_xpc.map(|(_, rss)| json!({"rss_kib":rss,"cold_start_includes_diagnostic_latency":true})),"sandbox":sandbox,"before_idle":before_idle,"after_idle":after_idle,"userns_negative":userns_negative,"stages_ms":{"host_sealed":sealed_ms,"vm_ready":vm_ready_ms,"cdp_ready":cold_ms},"normal_stop":round%2==0,"helper_group_empty":true,"helper_and_vz_stopped":true}),
            )
        })();
        match measured {
            Ok(sample) => {
                println!("browser_m0_sample={sample}");
                rounds.push(sample);
            }
            Err(error) => {
                failure = Some(error.to_string());
                break;
            }
        }
    }
    let mut times = rounds
        .iter()
        .filter_map(|s| s["cold_ms"].as_f64())
        .collect::<Vec<_>>();
    times.sort_by(f64::total_cmp);
    let p95 = (times.len() == 10).then(|| times[9]);
    let rss = rounds
        .iter()
        .filter_map(|s| s["idle_rss_kib"].as_u64())
        .max();
    let pass = rounds.len() == expected_samples
        && failure.is_none()
        && (smoke || p95.is_some_and(|x| x <= 2200.0) && rss.is_some_and(|x| x <= 450 * 1024));
    let report = json!({"schema_version":1,"kind":if smoke {"smoke"}else{"full"},"thresholds_verified":!smoke,"expected_samples":expected_samples,"rounds":rounds,"debug_stages":debug_stages,"sample_count":times.len(),"cold_start_p95_ms":p95,"max_idle_rss_kib":rss,"failure":failure,"pass":pass,"cache_condition":"fresh VM/profile; host filesystem cache retained","build_profile":"release","image_sha256":env::var("L3_BROWSER_SHA256").map_err(io::Error::other)?,"kernel_sha256":env::var("L3_KERNEL_SHA256").map_err(io::Error::other)?,"initrd_sha256":env::var("L3_INITRD_SHA256").map_err(io::Error::other)?,"helper_sha256":env::var("L3_HELPER_SHA256").map_err(io::Error::other)?,"os_build":env::var("L3_OS_BUILD").map_err(io::Error::other)?,"arch":env::consts::ARCH,"source_commit":env::var("L3_SOURCE_COMMIT").map_err(io::Error::other)?,"source_dirty":env::var("L3_SOURCE_DIRTY").map_err(io::Error::other)?});
    fs::write(
        report_path,
        serde_json::to_vec_pretty(&report).map_err(io::Error::other)?,
    )?;
    println!("browser_m0_report={report}");
    assert!(pass, "browser M0 acceptance thresholds or evidence failed");
    Ok(())
}

#[test]
#[ignore = "requires signed helper and locked browser image on physical Apple Silicon"]
fn browser_m0_rejects_untrusted_media_and_profiles() -> io::Result<()> {
    let root = env_path("L3_FIXTURE");
    let private = root.join("browser-rejections");
    new_private(&private)?;
    let (kernel, _kernel_pin) = stage("Image", "L3_KERNEL_SHA256", &root, &private)?;
    let (initrd, _initrd_pin) = stage("initrd.gz", "L3_INITRD_SHA256", &root, &private)?;
    let disk = private.join("workspace.ext4");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&disk)?
        .set_len(64 << 20)?;
    let unchanged = digest(&disk)?;
    let sha = env::var("L3_BROWSER_SHA256").map_err(io::Error::other)?;
    let mut browser = verify_opened_artifact(
        &env_path("L3_BROWSER_ROOTFS"),
        hex::decode(&sha)
            .map_err(io::Error::other)?
            .try_into()
            .map_err(|_| error("invalid browser digest"))?,
        240 << 20,
    )?;
    let rootfs = browser.seal(&private, std::ffi::OsStr::new("browser-rootfs.img"))?;
    let spec = VmSpec {
        role: VmRole::BrowserThin,
        mode: VmMode::Run,
        generation: DISK_GEN,
        kernel,
        initrd,
        disks: vec![
            DiskAttachmentSpec {
                role: DiskRole::Workspace,
                path: disk.clone(),
                read_only: false,
                generation: DISK_GEN,
                initialize: false,
                sha256: None,
            },
            DiskAttachmentSpec {
                role: DiskRole::Rootfs,
                path: rootfs.path().into(),
                read_only: true,
                generation: DISK_GEN,
                initialize: false,
                sha256: Some(sha),
            },
        ],
    };
    let mut wrong_hash = spec.clone();
    wrong_hash.disks[1].sha256 = Some("00".repeat(32));
    let mut writable = spec.clone();
    writable.disks[1].read_only = false;
    let mut reordered = spec.clone();
    reordered.disks.swap(0, 1);
    let mut duplicated = spec.clone();
    duplicated.disks.push(spec.disks[0].clone());
    let mut extraction = spec.clone();
    extraction.mode = VmMode::ReadOnlyExtract;
    let baseline = xpcs()?;
    for (name, bad) in [
        ("rootfs_digest", wrong_hash),
        ("writable_rootfs", writable),
        ("role_order", reordered),
        ("duplicate_role", duplicated),
        ("browser_extract", extraction),
    ] {
        let mut host = Host::spawn(DISK_GEN)?;
        if host.request(HostToHelper::Boot { spec: bad })?.0 != HelperToHost::Rejected {
            return Err(error("invalid browser media accepted"));
        }
        drop(host);
        if xpcs()? != baseline || digest(&disk)? != unchanged {
            return Err(error("rejected boot mutated workspace or left VM"));
        }
        println!("browser_m0_rejection={name}");
    }
    let mut host = Host::spawn(DISK_GEN)?;
    let mut unknown = serde_json::to_value(&spec).map_err(io::Error::other)?;
    unknown["role"] = serde_json::json!("unknown");
    write_frame(
        &mut host.socket,
        DISK_GEN,
        &serde_json::json!({"type":"boot","spec":unknown}),
    )?;
    wait_read(&host.socket)?;
    match receive::<HelperToHost>(&mut host.socket, DISK_GEN) {
        Ok((HelperToHost::Rejected, None)) => (),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) => {}
        _ => return Err(error("unknown browser profile accepted")),
    }
    drop(host);
    if xpcs()? != baseline || digest(&disk)? != unchanged {
        return Err(error("unknown profile mutated workspace or left VM"));
    }
    println!("browser_m0_rejection=unknown_profile");
    fs::write(
        root.join("browser-rejections.json"),
        b"{\"passed\":6,\"workspace_unchanged\":true,\"no_vm_started\":true}",
    )?;
    Ok(())
}
