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
        cmd.env_clear()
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
        assert_eq!(
            self.request(HostToHelper::Release { conn_id: id })?.0,
            HelperToHost::Released { conn_id: id }
        );
        Ok(())
    }
    fn guest(&mut self, req: HostToGuest) -> io::Result<GuestToHost> {
        let run_exec = matches!(req, HostToGuest::RunExec { .. });
        let (mut stream, id) = self.open(Purpose::Control)?;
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
        assert_eq!(
            self.request(HostToHelper::Boot { spec })?.0,
            HelperToHost::Started
        );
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
        assert_eq!(live.difference(baseline).count(), 1);
        if eof {
            self.socket.shutdown(std::net::Shutdown::Both)?
        } else {
            assert_eq!(self.request(HostToHelper::Stop)?.0, HelperToHost::Stopped)
        }
        assert!(until(Duration::from_secs(5), || self.child.try_wait())?.success());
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
