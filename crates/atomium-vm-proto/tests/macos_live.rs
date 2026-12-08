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
const BROWSER_M0_COLD_START_P95_MAX_MS: f64 = 2200.0;
const BROWSER_M0_CHROMIUM_PSS_MAX_KIB: u64 = 450 * 1024;
const BROWSER_M0_HOST_IDLE_RSS_MAX_KIB: u64 = 900 * 1024;
const BROWSER_M0_HOST_PRESSURE_HEALTHY: u32 = 1;
const CHROMIUM_REQUIRED_GROUPS: [&str; 5] = ["browser", "renderer", "gpu", "utility", "zygote"];

fn host_memory_pressure_level() -> io::Result<u32> {
    let mut level: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.memorystatus_vm_pressure_level".as_ptr(),
            (&mut level as *mut u32).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len != std::mem::size_of::<u32>() {
        return Err(io::Error::last_os_error());
    }
    Ok(level)
}

fn extract_chromium_pss_kib(after_idle: &serde_json::Value) -> io::Result<u64> {
    let memory = after_idle
        .get("memory")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| error("after_idle.memory missing"))?;
    let denied = memory
        .get("smaps_permission_denied_by_errno")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| error("smaps_permission_denied_by_errno missing"))?;
    if !denied.is_empty() {
        return Err(error("Guest smaps_rollup permission denied"));
    }
    if memory
        .get("vanished_processes")
        .and_then(serde_json::Value::as_u64)
        != Some(0)
    {
        return Err(error("Guest vanished_processes nonzero or missing"));
    }
    let meminfo = memory
        .get("meminfo_kib")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| error("after_idle.memory.meminfo_kib missing"))?;
    if meminfo
        .get("SwapCached")
        .and_then(serde_json::Value::as_u64)
        != Some(0)
    {
        return Err(error("Guest SwapCached nonzero or missing"));
    }
    let vmstat = memory
        .get("vmstat")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| error("after_idle.memory.vmstat missing"))?;
    for key in ["pswpin", "pswpout"] {
        if vmstat.get(key).and_then(serde_json::Value::as_u64) != Some(0) {
            return Err(error("Guest vmstat swap counter nonzero or missing"));
        }
    }
    let groups = memory
        .get("process_groups_kib")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| error("after_idle.memory.process_groups_kib missing"))?;
    for (name, group) in groups {
        if !CHROMIUM_REQUIRED_GROUPS.contains(&name.as_str())
            && !matches!(name.as_str(), "browser_other" | "guest_other")
        {
            return Err(error("unexpected process group in after_idle.memory"));
        }
        let counters = group
            .as_object()
            .ok_or_else(|| error("process group counters must be an object"))?;
        if counters.get("Swap").and_then(serde_json::Value::as_u64) != Some(0)
            || counters.get("SwapPss").and_then(serde_json::Value::as_u64) != Some(0)
        {
            return Err(error("Guest process swap nonzero or missing"));
        }
    }
    let expected_renderers = after_idle
        .get("renderer_count")
        .and_then(serde_json::Value::as_u64)
        .filter(|&n| n > 0)
        .ok_or_else(|| error("after_idle.renderer_count missing or zero"))?;
    let mut total_pss_kib = 0u64;
    for name in CHROMIUM_REQUIRED_GROUPS {
        let counters = groups
            .get(name)
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| error("required Chromium process group missing"))?;
        let count = counters
            .get("process_count")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| error("Chromium process_count missing"))?;
        if count == 0 {
            return Err(error("Chromium process group has zero processes"));
        }
        if name == "renderer" && count != expected_renderers {
            return Err(error(
                "renderer smaps_rollup count differs from CDP renderer_count",
            ));
        }
        let pss = counters
            .get("Pss")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| error("Chromium group Pss missing"))?;
        total_pss_kib = total_pss_kib
            .checked_add(pss)
            .ok_or_else(|| error("Chromium PSS sum overflow"))?;
    }
    if let Some(other) = groups.get("browser_other") {
        let counters = other
            .as_object()
            .ok_or_else(|| error("browser_other counters must be an object"))?;
        let pss = counters
            .get("Pss")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| error("browser_other Pss missing"))?;
        total_pss_kib = total_pss_kib
            .checked_add(pss)
            .ok_or_else(|| error("Chromium PSS sum overflow"))?;
    }
    if total_pss_kib == 0 {
        return Err(error("Chromium total PSS must be positive"));
    }
    Ok(total_pss_kib)
}

#[derive(Debug, PartialEq)]
struct BrowserM0Evaluation {
    sample_count: usize,
    cold_start_p95_ms: Option<f64>,
    max_chromium_pss_kib: Option<u64>,
    max_idle_rss_kib: Option<u64>,
    max_host_pressure_level: Option<u32>,
    host_pressure_healthy: bool,
    pass: bool,
}

fn evaluate_browser_m0(
    expected_samples: usize,
    smoke: bool,
    rounds: &[serde_json::Value],
    failure: Option<&str>,
) -> BrowserM0Evaluation {
    let mut times = rounds
        .iter()
        .filter_map(|s| s["cold_ms"].as_f64())
        .filter(|x| x.is_finite() && *x > 0.0)
        .collect::<Vec<_>>();
    times.sort_by(f64::total_cmp);
    let cold_start_p95_ms =
        (!smoke && expected_samples == 10 && times.len() == 10).then(|| times[9]);
    let pss_samples = rounds
        .iter()
        .filter_map(|s| s["chromium_pss_kib"].as_u64())
        .filter(|&x| x > 0)
        .collect::<Vec<_>>();
    let max_chromium_pss_kib = (pss_samples.len() == rounds.len())
        .then(|| pss_samples.iter().copied().max())
        .flatten();
    let rss_samples = rounds
        .iter()
        .filter_map(|s| s["idle_rss_kib"].as_u64())
        .filter(|&x| x > 0)
        .collect::<Vec<_>>();
    let max_idle_rss_kib = (rss_samples.len() == rounds.len())
        .then(|| rss_samples.iter().copied().max())
        .flatten();
    let mut pressure_samples = Vec::with_capacity(rounds.len() * 2);
    for round in rounds {
        for key in ["host_pressure_before_idle", "host_pressure_at_rss"] {
            if let Some(level) = round[key].as_u64().and_then(|v| u32::try_from(v).ok()) {
                pressure_samples.push(level);
            }
        }
    }
    let max_host_pressure_level = (pressure_samples.len() == rounds.len() * 2)
        .then(|| pressure_samples.iter().copied().max())
        .flatten();
    let host_pressure_healthy = pressure_samples.len() == expected_samples * 2
        && pressure_samples
            .iter()
            .all(|&level| level == BROWSER_M0_HOST_PRESSURE_HEALTHY);
    let complete = rounds.len() == expected_samples
        && failure.is_none()
        && times.len() == expected_samples
        && pss_samples.len() == expected_samples
        && rss_samples.len() == expected_samples
        && pressure_samples.len() == expected_samples * 2;
    let pass = complete
        && (smoke
            || host_pressure_healthy
                && cold_start_p95_ms.is_some_and(|x| x <= BROWSER_M0_COLD_START_P95_MAX_MS)
                && max_chromium_pss_kib.is_some_and(|x| x <= BROWSER_M0_CHROMIUM_PSS_MAX_KIB)
                && max_idle_rss_kib.is_some_and(|x| x <= BROWSER_M0_HOST_IDLE_RSS_MAX_KIB));
    BrowserM0Evaluation {
        sample_count: times.len(),
        cold_start_p95_ms,
        max_chromium_pss_kib,
        max_idle_rss_kib,
        max_host_pressure_level,
        host_pressure_healthy,
        pass,
    }
}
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
            let host_pressure_before_idle = host_memory_pressure_level()?;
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
            let host_pressure_at_rss = host_memory_pressure_level()?;
            let after_idle = observe(&mut stream)?;
            let chromium_pss_kib = extract_chromium_pss_kib(&after_idle)?;
            let stage_entry = debug_stages.last_mut().expect("round stage exists");
            stage_entry["about_blank_idle_rss_kib"] = json!(rss_kib);
            stage_entry["about_blank_chromium_pss_kib"] = json!(chromium_pss_kib);
            stage_entry["host_pressure_before_idle"] = json!(host_pressure_before_idle);
            stage_entry["host_pressure_at_rss"] = json!(host_pressure_at_rss);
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
                json!({"round":round+1,"cold_ms":cold_ms,"chromium_pss_kib":chromium_pss_kib,"idle_rss_kib":rss_kib,"host_pressure_before_idle":host_pressure_before_idle,"host_pressure_at_rss":host_pressure_at_rss,"idle_page":"about:blank","artifact_timings_ms":artifact_timings,"smoke_boot_xpc":boot_xpc.map(|(_, rss)| json!({"rss_kib":rss,"cold_start_includes_diagnostic_latency":true})),"sandbox":sandbox,"before_idle":before_idle,"after_idle":after_idle,"userns_negative":userns_negative,"stages_ms":{"host_sealed":sealed_ms,"vm_ready":vm_ready_ms,"cdp_ready":cold_ms},"normal_stop":round%2==0,"helper_group_empty":true,"helper_and_vz_stopped":true}),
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
    let eval = evaluate_browser_m0(expected_samples, smoke, &rounds, failure.as_deref());
    let report = json!({"schema_version":1,"kind":if smoke {"smoke"}else{"full"},"thresholds_verified":!smoke,"thresholds_applied":!smoke,"expected_samples":expected_samples,"rounds":rounds,"debug_stages":debug_stages,"sample_count":eval.sample_count,"cold_start_p95_ms":eval.cold_start_p95_ms,"max_chromium_pss_kib":eval.max_chromium_pss_kib,"max_idle_rss_kib":eval.max_idle_rss_kib,"max_host_pressure_level":eval.max_host_pressure_level,"host_pressure_healthy":eval.host_pressure_healthy,"thresholds":{"cold_start_p95_ms_max":BROWSER_M0_COLD_START_P95_MAX_MS,"chromium_pss_kib_max":BROWSER_M0_CHROMIUM_PSS_MAX_KIB,"idle_rss_kib_max":BROWSER_M0_HOST_IDLE_RSS_MAX_KIB,"host_pressure_level_required":BROWSER_M0_HOST_PRESSURE_HEALTHY},"failure":failure,"pass":eval.pass,"cache_condition":"fresh VM/profile; host filesystem cache retained","build_profile":"release","image_sha256":env::var("L3_BROWSER_SHA256").map_err(io::Error::other)?,"kernel_sha256":env::var("L3_KERNEL_SHA256").map_err(io::Error::other)?,"initrd_sha256":env::var("L3_INITRD_SHA256").map_err(io::Error::other)?,"helper_sha256":env::var("L3_HELPER_SHA256").map_err(io::Error::other)?,"os_build":env::var("L3_OS_BUILD").map_err(io::Error::other)?,"arch":env::consts::ARCH,"source_commit":env::var("L3_SOURCE_COMMIT").map_err(io::Error::other)?,"source_dirty":env::var("L3_SOURCE_DIRTY").map_err(io::Error::other)?});
    fs::write(
        report_path,
        serde_json::to_vec_pretty(&report).map_err(io::Error::other)?,
    )?;
    println!("browser_m0_report={report}");
    assert!(
        eval.pass,
        "browser M0 acceptance thresholds or evidence failed"
    );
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

#[cfg(test)]
mod browser_m0_threshold_tests {
    use super::*;
    use serde_json::json;

    fn sample_after_idle() -> serde_json::Value {
        json!({
            "renderer_count": 3,
            "memory": {
                "smaps_permission_denied_by_errno": {},
                "vanished_processes": 0,
                "meminfo_kib": { "SwapCached": 0 },
                "vmstat": { "pswpin": 0, "pswpout": 0 },
                "process_groups_kib": {
                    "browser": { "process_count": 1, "Pss": 136_000, "Swap": 0, "SwapPss": 0 },
                    "renderer": { "process_count": 3, "Pss": 134_000, "Swap": 0, "SwapPss": 0 },
                    "gpu": { "process_count": 1, "Pss": 52_000, "Swap": 0, "SwapPss": 0 },
                    "utility": { "process_count": 2, "Pss": 43_000, "Swap": 0, "SwapPss": 0 },
                    "zygote": { "process_count": 3, "Pss": 37_000, "Swap": 0, "SwapPss": 0 },
                    "guest_other": { "process_count": 3, "Pss": 99_999, "Swap": 0, "SwapPss": 0 }
                }
            }
        })
    }

    fn ten_rounds(
        cold_ms: f64,
        chromium_pss_kib: u64,
        idle_rss_kib: u64,
    ) -> Vec<serde_json::Value> {
        (0..10)
            .map(|i| {
                json!({
                    "round": i + 1,
                    "cold_ms": cold_ms,
                    "chromium_pss_kib": chromium_pss_kib,
                    "idle_rss_kib": idle_rss_kib,
                    "host_pressure_before_idle": BROWSER_M0_HOST_PRESSURE_HEALTHY,
                    "host_pressure_at_rss": BROWSER_M0_HOST_PRESSURE_HEALTHY,
                })
            })
            .collect()
    }

    #[test]
    fn host_memory_pressure_level_reads_darwin_sysctl() {
        let level = host_memory_pressure_level().expect("sysctl pressure level readable");
        assert!(matches!(level, 1 | 2 | 4));
    }

    #[test]
    fn extract_chromium_pss_sums_required_groups_and_excludes_guest_other() {
        let after_idle = sample_after_idle();
        assert_eq!(
            extract_chromium_pss_kib(&after_idle).unwrap(),
            136_000 + 134_000 + 52_000 + 43_000 + 37_000
        );

        let mut with_other = sample_after_idle();
        with_other["memory"]["process_groups_kib"]["browser_other"] =
            json!({ "process_count": 1, "Pss": 1_024, "Swap": 0, "SwapPss": 0 });
        assert_eq!(
            extract_chromium_pss_kib(&with_other).unwrap(),
            136_000 + 134_000 + 52_000 + 43_000 + 37_000 + 1_024
        );
    }

    #[test]
    fn extract_chromium_pss_rejects_permission_denied_swap_vanished_overflow_and_missing_groups() {
        let mut denied = sample_after_idle();
        denied["memory"]["smaps_permission_denied_by_errno"]["13"] = json!(1);
        assert!(extract_chromium_pss_kib(&denied).is_err());

        let mut vanished = sample_after_idle();
        vanished["memory"]["vanished_processes"] = json!(1);
        assert!(extract_chromium_pss_kib(&vanished).is_err());

        let mut renderer_mismatch = sample_after_idle();
        renderer_mismatch["memory"]["process_groups_kib"]["renderer"]["process_count"] = json!(2);
        assert!(extract_chromium_pss_kib(&renderer_mismatch).is_err());

        let mut swap_cached = sample_after_idle();
        swap_cached["memory"]["meminfo_kib"]["SwapCached"] = json!(4);
        assert!(extract_chromium_pss_kib(&swap_cached).is_err());

        let mut pswpout = sample_after_idle();
        pswpout["memory"]["vmstat"]["pswpout"] = json!(1);
        assert!(extract_chromium_pss_kib(&pswpout).is_err());

        let mut group_swap = sample_after_idle();
        group_swap["memory"]["process_groups_kib"]["renderer"]["SwapPss"] = json!(4);
        assert!(extract_chromium_pss_kib(&group_swap).is_err());

        let mut missing_group = sample_after_idle();
        missing_group["memory"]["process_groups_kib"]
            .as_object_mut()
            .unwrap()
            .remove("renderer");
        assert!(extract_chromium_pss_kib(&missing_group).is_err());

        let mut zero_count = sample_after_idle();
        zero_count["memory"]["process_groups_kib"]["gpu"]["process_count"] = json!(0);
        assert!(extract_chromium_pss_kib(&zero_count).is_err());

        let mut overflow = sample_after_idle();
        overflow["memory"]["process_groups_kib"]["browser"]["Pss"] = json!(u64::MAX);
        assert!(extract_chromium_pss_kib(&overflow).is_err());

        let mut unknown_group = sample_after_idle();
        unknown_group["memory"]["process_groups_kib"]["mystery"] =
            json!({ "process_count": 1, "Pss": 100, "Swap": 0, "SwapPss": 0 });
        assert!(extract_chromium_pss_kib(&unknown_group).is_err());
    }

    #[test]
    fn evaluate_browser_m0_accepts_exact_boundaries_and_rejects_overflows_and_pressure() {
        let exact = ten_rounds(
            BROWSER_M0_COLD_START_P95_MAX_MS,
            BROWSER_M0_CHROMIUM_PSS_MAX_KIB,
            BROWSER_M0_HOST_IDLE_RSS_MAX_KIB,
        );
        let eval = evaluate_browser_m0(10, false, &exact, None);
        assert!(eval.pass);
        assert_eq!(eval.sample_count, 10);
        assert_eq!(eval.cold_start_p95_ms, Some(2200.0));
        assert_eq!(eval.max_chromium_pss_kib, Some(450 * 1024));
        assert_eq!(eval.max_idle_rss_kib, Some(900 * 1024));
        assert_eq!(eval.max_host_pressure_level, Some(1));
        assert!(eval.host_pressure_healthy);

        // Orthogonal threshold breaches: each axis independently fails acceptance.
        let mut slow = exact.clone();
        slow[9]["cold_ms"] = json!(2200.01);
        assert!(!evaluate_browser_m0(10, false, &slow, None).pass);

        let mut high_pss = exact.clone();
        high_pss[4]["chromium_pss_kib"] = json!(BROWSER_M0_CHROMIUM_PSS_MAX_KIB + 1);
        assert!(!evaluate_browser_m0(10, false, &high_pss, None).pass);

        let mut high_rss = exact.clone();
        high_rss[2]["idle_rss_kib"] = json!(BROWSER_M0_HOST_IDLE_RSS_MAX_KIB + 1);
        assert!(!evaluate_browser_m0(10, false, &high_rss, None).pass);

        // Non-healthy host pressure (compressed RSS regime) must fail even when RSS is low.
        let mut pressured_rss = ten_rounds(1700.0, 395 * 1024, 436 * 1024);
        pressured_rss[5]["host_pressure_at_rss"] = json!(2);
        let pressured_eval = evaluate_browser_m0(10, false, &pressured_rss, None);
        assert!(!pressured_eval.pass);
        assert!(!pressured_eval.host_pressure_healthy);
        assert_eq!(pressured_eval.max_host_pressure_level, Some(2));

        let mut pressured_before = exact.clone();
        pressured_before[0]["host_pressure_before_idle"] = json!(4);
        assert!(!evaluate_browser_m0(10, false, &pressured_before, None).pass);

        let mut missing_pressure = exact.clone();
        missing_pressure[3]
            .as_object_mut()
            .unwrap()
            .remove("host_pressure_at_rss");
        let missing_pressure_eval = evaluate_browser_m0(10, false, &missing_pressure, None);
        assert!(!missing_pressure_eval.pass);
        assert_eq!(missing_pressure_eval.max_host_pressure_level, None);

        // Missing/zero metrics, missing sample, or recorded failure must fail.
        let mut zero_cold = exact.clone();
        zero_cold[0]["cold_ms"] = json!(0.0);
        assert!(!evaluate_browser_m0(10, false, &zero_cold, None).pass);

        let mut zero_rss = exact.clone();
        zero_rss[0]["idle_rss_kib"] = json!(0);
        assert!(!evaluate_browser_m0(10, false, &zero_rss, None).pass);

        assert!(!evaluate_browser_m0(10, false, &exact[..9], None).pass);
        assert!(!evaluate_browser_m0(10, false, &exact, Some("probe error")).pass);

        // Smoke mode records metrics without asserting full-suite P95/pressure thresholds.
        let smoke = evaluate_browser_m0(1, true, &exact[..1], None);
        assert!(smoke.pass);
        assert_eq!(smoke.cold_start_p95_ms, None);
        assert_eq!(smoke.max_chromium_pss_kib, Some(450 * 1024));
        assert_eq!(smoke.max_idle_rss_kib, Some(900 * 1024));
        assert_eq!(smoke.max_host_pressure_level, Some(1));
    }
}
