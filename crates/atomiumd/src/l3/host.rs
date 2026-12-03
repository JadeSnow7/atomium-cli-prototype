//! The daemon worker is the sole reader and writer of each private fd 3 channel.
use super::{SandboxInstance, Termination};
use anyhow::{bail, ensure, Result};
use atomium_vm_proto::{
    read_frame, rights::with_spawn_guard, write_frame, GuestToHost, HelperToHost, HostToGuest,
    HostToHelper, Purpose, VmSpec,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Identity {
    pub pid: i32,
    pub start: i64,
}
impl Identity {
    pub fn current(pid: i32) -> Option<Self> {
        Some(Self {
            pid,
            start: atomium_core::process_start_time(pid.into())?,
        })
    }
    pub fn alive(self) -> bool {
        self.pid > 1
            && self.start > 0
            && Self::current(self.pid).is_some_and(|now| now.start == self.start)
    }
    pub fn gone(self) -> bool {
        let rc = unsafe { libc::kill(self.pid, 0) };
        (rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH))
            || Self::current(self.pid).is_some_and(|actual| actual.start != self.start)
    }
}

pub(super) struct L3LinuxVmBackend {
    pub child: std::sync::Arc<std::sync::Mutex<atomium_runtime::SandboxInstance<Child>>>,
    state: std::sync::Arc<crate::DaemonState>,
    wire: super::channel::Channel,
    generation: u64,
    next_id: u64,
    pub identity: Option<Identity>,
    pub xpc: Option<Identity>,
}
fn interrupted() -> anyhow::Error {
    anyhow::anyhow!("VM generation revoked")
}

impl L3LinuxVmBackend {
    pub fn spawn(
        helper: &Path,
        vm: std::sync::Arc<SandboxInstance>,
        state: std::sync::Arc<crate::DaemonState>,
    ) -> Result<Self> {
        let (wire, peer) = with_spawn_guard(UnixStream::pair)?;
        let raw = peer.as_raw_fd();
        let mut cmd = Command::new(helper);
        cmd.arg0("atomium-vm-host")
            .process_group(0)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(all(test, target_os = "macos"))]
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(raw, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let generation = vm.generation;
        let wire = super::channel::Channel::new(wire, vm, state.clone())?;
        let child = with_spawn_guard(|| cmd.spawn())?;
        let pid = child.id() as i32;
        let child = atomium_runtime::SandboxInstance::new(child, Some(pid.into()));
        let identity = child.proc_start.map(|start| Identity { pid, start });
        Ok(Self {
            child: std::sync::Arc::new(std::sync::Mutex::new(child)),
            state,
            wire,
            generation,
            next_id: 0,
            identity,
            xpc: None,
        })
    }
    fn request(
        &mut self,
        vm: &SandboxInstance,
        m: HostToHelper,
        deadline: Instant,
    ) -> Result<(HelperToHost, Option<OwnedFd>)> {
        self.wire.request(vm, &self.state, m, deadline)
    }
    fn open(
        &mut self,
        vm: &SandboxInstance,
        purpose: Purpose,
        end: Instant,
    ) -> Result<(UnixStream, u64)> {
        self.next_id += 1;
        let id = self.next_id;
        let (reply, fd) = self.request(
            vm,
            HostToHelper::Open {
                conn_id: id,
                purpose,
            },
            end,
        )?;
        if reply == HelperToHost::Rejected {
            return Err(io::Error::from(io::ErrorKind::ConnectionRefused).into());
        }
        ensure!(
            reply
                == HelperToHost::Connected {
                    conn_id: id,
                    purpose
                },
            "unexpected connection"
        );
        let stream = UnixStream::from(fd.ok_or_else(|| anyhow::anyhow!("missing stream"))?);
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        vm.track(id, purpose, &stream)?;
        Ok((stream, id))
    }
    fn release(
        &mut self,
        vm: &SandboxInstance,
        id: u64,
        stream: UnixStream,
        end: Instant,
    ) -> Result<()> {
        drop(stream);
        vm.untrack(id);
        ensure!(
            self.request(vm, HostToHelper::Release { conn_id: id }, end)?
                .0
                == HelperToHost::Released { conn_id: id },
            "release rejected"
        );
        Ok(())
    }
    fn send_guest(
        &self,
        vm: &SandboxInstance,
        stream: &UnixStream,
        message: &HostToGuest,
        manifest: Option<&str>,
    ) -> Result<()> {
        let mut frame = Vec::new();
        write_frame(&mut frame, self.generation, message)?;
        let _gate = vm.permit(&self.state)?;
        if let Some(manifest) = manifest {
            ensure!(
                crate::isolation::l3_evidence_current(&self.state, manifest),
                "VM admission expired"
            );
        }
        let n = unsafe {
            libc::send(
                stream.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        ensure!(n == frame.len() as isize, "guest frame not committed");
        #[cfg(all(test, target_os = "macos"))]
        if matches!(message, HostToGuest::RunExec { .. }) {
            self.state
                .l3
                .hooks
                .exec_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
    pub fn project(
        &mut self,
        vm: &SandboxInstance,
        path: String,
        bytes: &[u8],
        end: Instant,
    ) -> Result<()> {
        use std::io::Write;
        let (stream, id) = self.open(vm, Purpose::Control, end)?;
        self.send_guest(
            vm,
            &stream,
            &HostToGuest::ProjectCredential {
                relative_home_path: path,
                size: bytes.len().try_into()?,
            },
            None,
        )?;
        let mut control = atomium_vm_proto::timed_socket::TimedSocket::new(
            &stream,
            Duration::from_secs(5).min(end.saturating_duration_since(Instant::now())),
        );
        control.write_all(bytes)?;
        ensure!(
            read_frame::<GuestToHost>(&mut control, self.generation)? == GuestToHost::Ok,
            "credential projection failed"
        );
        self.release(vm, id, stream, end)
    }

    pub fn descriptor_canary(
        &mut self,
        vm: &SandboxInstance,
        helper: &Path,
        stage: &mut &'static str,
    ) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(6);
        let (mut stream, id) = self.open(vm, Purpose::Control, end)?;
        let fd = stream.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        ensure!(
            flags >= 0 && flags & libc::FD_CLOEXEC != 0,
            "missing CLOEXEC"
        );
        let observer = |inherit| -> io::Result<Child> {
            let mut child = Command::new(helper);
            child
                .args(["--probe-child-fd", &fd.to_string()])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if inherit {
                // Positive control only. Clear the flag in the forked probe child.
                unsafe {
                    child.pre_exec(move || {
                        if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            with_spawn_guard(|| child.spawn())
        };
        let observe = |inherit| -> Result<std::process::ExitStatus> {
            let mut child = observer(inherit)?;
            let result = (|| loop {
                ensure!(!vm.revoked(), "child observer generation revoked");
                ensure!(Instant::now() < end, "child observer deadline");
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                std::thread::sleep(Duration::from_millis(10));
            })();
            if result.is_err() {
                child.kill()?;
                child.wait()?;
            }
            result
        };
        *stage = "inherited child positive control";
        ensure!(
            observe(true)?.code() == Some(0),
            "child observer lacks a positive control"
        );
        *stage = "live descriptor guest control";
        std::thread::scope(|scope| -> Result<()> {
            let observer = scope.spawn(|| observe(false));
            self.send_guest(vm, &stream, &HostToGuest::RunProbe, None)?;
            wait_read(&stream, end, || vm.revoked())?;
            ensure!(
                matches!(
                    read_frame::<GuestToHost>(&mut stream, self.generation)?,
                    GuestToHost::Probe {
                        uid: 1000,
                        gid: 1000,
                        ..
                    }
                ),
                "received descriptor unusable"
            );
            *stage = "non-target child descriptor isolation";
            ensure!(
                observer
                    .join()
                    .map_err(|_| anyhow::anyhow!("child observer failed"))??
                    .code()
                    == Some(3),
                "descriptor visible after exec"
            );
            Ok(())
        })?;
        self.release(vm, id, stream, end)
    }

    pub(super) fn guest(
        &mut self,
        vm: &SandboxInstance,
        m: HostToGuest,
        end: Instant,
    ) -> Result<GuestToHost> {
        let run_exec = matches!(m, HostToGuest::RunExec { .. });
        let (mut stream, id) = self.open(vm, Purpose::Control, end)?;
        self.send_guest(vm, &stream, &m, None)?;
        let reply = loop {
            wait_read(&stream, end, || vm.revoked())?;
            let frame = read_frame(&mut stream, self.generation)?;
            if run_exec && matches!(frame, GuestToHost::Output { .. }) {
                continue;
            }
            break frame;
        };
        self.release(vm, id, stream, end)?;
        Ok(reply)
    }
    pub fn boot(
        &mut self,
        vm: &SandboxInstance,
        spec: VmSpec,
        baseline: &Path,
        files: &[atomium_protocol::SnapshotFileEntry],
        started: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(90);
        self.boot_ready(vm, spec, end, started)?;
        if vm.inner.lock().unwrap().phase == super::VmPhase::Probing {
            ensure!(
                self.request(vm, HostToHelper::InspectPolicy, end)?.0
                    == HelperToHost::PolicyVerified,
                "runtime device policy unverified"
            );
            let stale = HostToGuest::MountWorkspace {
                disk_generation: self.generation ^ 1,
                initialize: true,
            };
            ensure!(
                self.guest(vm, stale, end)? == GuestToHost::Rejected,
                "wrong disk generation accepted"
            );
        }
        self.import_baseline(vm, baseline, files, end)
    }

    pub fn boot_ready(
        &mut self,
        vm: &SandboxInstance,
        spec: VmSpec,
        end: Instant,
        started: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            self.request(vm, HostToHelper::Boot { spec }, end)?.0 == HelperToHost::Started,
            "boot rejected"
        );
        started(self)?;
        loop {
            match self.guest(vm, HostToGuest::Ping, end) {
                Ok(GuestToHost::Pong) => break,
                Err(e)
                    if e.downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
                        && Instant::now() < end =>
                {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => bail!("guest handshake failed"),
            }
        }
        Ok(())
    }
    fn import_baseline(
        &mut self,
        vm: &SandboxInstance,
        baseline: &Path,
        files: &[atomium_protocol::SnapshotFileEntry],
        end: Instant,
    ) -> Result<()> {
        let unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        ensure!(
            self.guest(vm, HostToGuest::SyncClock { unix_seconds }, end)? == GuestToHost::Ok,
            "guest clock initialization failed"
        );
        ensure!(
            self.guest(
                vm,
                HostToGuest::MountWorkspace {
                    disk_generation: self.generation,
                    initialize: true
                },
                end
            )? == GuestToHost::StorageReady { read_only: false },
            "workspace rejected"
        );
        let (mut stream, id) = self.open(vm, Purpose::Storage, end)?;
        self.send_guest(vm, &stream, &HostToGuest::ImportStream, None)?;
        let mut expected = files.iter();
        let hash = atomium_vm_proto::workspace::encode_verified(
            &mut stream,
            baseline,
            |path, size, executable, hash| {
                expected.next().is_some_and(|f| {
                    f.relative_path == path
                        && f.size_bytes == size
                        && f.executable == executable
                        && f.sha256 == hex::encode(hash)
                })
            },
        )?;
        ensure!(expected.next().is_none(), "missing baseline record");
        ensure!(
            read_frame::<GuestToHost>(&mut stream, self.generation)?
                == GuestToHost::StreamComplete { sha256: hash },
            "workspace receipt mismatch"
        );
        self.release(vm, id, stream, end)?;
        ensure!(
            self.guest(vm, HostToGuest::RunProbe, end)?
                == GuestToHost::Probe {
                    uid: 1000,
                    gid: 1000,
                    vsock_errno: libc::EPERM
                },
            "guest probe failed"
        );
        Ok(())
    }
    pub fn identity_canary(
        &mut self,
        vm: &SandboxInstance,
        nonce: String,
        end: Instant,
    ) -> Result<()> {
        ensure!(
            self.guest(
                vm,
                HostToGuest::Canary {
                    kind: atomium_vm_proto::CanaryKind::Identity,
                    nonce
                },
                end
            )? == GuestToHost::Ok,
            "identity canary rejected"
        );
        Ok(())
    }
    pub fn file_canary(&mut self, vm: &SandboxInstance, nonce: String, end: Instant) -> Result<()> {
        ensure!(
            self.guest(
                vm,
                HostToGuest::Canary {
                    kind: atomium_vm_proto::CanaryKind::Files,
                    nonce
                },
                end
            )? == GuestToHost::Ok,
            "file canary rejected"
        );
        Ok(())
    }
    pub(super) fn verify_extract_policy(
        &mut self,
        vm: &SandboxInstance,
        end: Instant,
    ) -> Result<()> {
        ensure!(
            self.request(vm, HostToHelper::InspectPolicy, end)?.0 == HelperToHost::PolicyVerified,
            "extractor device policy unverified"
        );
        ensure!(
            self.guest(vm, HostToGuest::InspectExtractIsolation, end)? == GuestToHost::Ok,
            "extractor service isolation unverified"
        );
        Ok(())
    }
    pub fn mount_extract(
        &mut self,
        vm: &SandboxInstance,
        disk_generation: u64,
        end: Instant,
    ) -> Result<()> {
        ensure!(
            self.guest(
                vm,
                HostToGuest::MountWorkspace {
                    disk_generation,
                    initialize: false
                },
                end
            )? == GuestToHost::StorageReady { read_only: true },
            "read-only mount refused"
        );
        ensure!(
            self.guest(vm, HostToGuest::InspectStorage, end)?
                == GuestToHost::StorageStatus {
                    root_read_only: true,
                    block_read_only: true,
                    mount_read_only: true,
                    noload: true,
                    write_errno: libc::EROFS
                },
            "read-only inspection refused"
        );
        Ok(())
    }

    pub fn export(
        &mut self,
        vm: &SandboxInstance,
        path: &Path,
        limits: atomium_vm_proto::workspace::Limits,
        end: Instant,
        contains: impl Fn(&[u8]) -> bool,
    ) -> Result<()> {
        let (stream, id) = self.open(vm, Purpose::Storage, end)?;
        self.send_guest(vm, &stream, &HostToGuest::ExportStream, None)?;
        #[cfg(all(test, target_os = "macos"))]
        if self
            .state
            .l3
            .hooks
            .pause_stream
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.state.l3.hooks.stream_entered.notify_one();
            while self
                .state
                .l3
                .hooks
                .pause_stream
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                vm.admit(|| ())?;
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let mut timed = atomium_vm_proto::timed_socket::TimedSocket::new(
            &stream,
            end.saturating_duration_since(Instant::now()),
        );
        let sha256 =
            atomium_vm_proto::workspace::decode_checked(&mut timed, path, limits, contains)?;
        ensure!(
            read_frame::<GuestToHost>(&mut timed, self.generation)?
                == GuestToHost::StreamComplete { sha256 },
            "storage receipt mismatch"
        );
        self.release(vm, id, stream, end)
    }

    pub fn execute(
        &mut self,
        vm: &SandboxInstance,
        command: HostToGuest,
        deadline: Instant,
        manifest: &str,
        started: impl FnOnce() -> Result<()>,
        mut on_output: impl FnMut(bool, bool, String),
    ) -> Result<i32> {
        let (mut stream, id) = self.open(vm, Purpose::Control, deadline)?;
        self.send_guest(vm, &stream, &command, Some(manifest))?;
        started()?;
        let mut quiesced = false;
        let status = loop {
            poll_read(&stream, deadline, || {
                ensure!(!vm.revoked(), "generation revoked");
                if !quiesced && vm.freeze_requested() {
                    let (mut storage, id) = self.open(vm, Purpose::Storage, deadline)?;
                    self.send_guest(vm, &storage, &HostToGuest::Quiesce, None)?;
                    ensure!(
                        read_frame::<GuestToHost>(&mut storage, self.generation)?
                            == GuestToHost::Ok,
                        "quiesce failed"
                    );
                    self.release(vm, id, storage, deadline)?;
                    quiesced = true;
                }
                Ok(())
            })?;
            match read_frame(&mut stream, self.generation)? {
                GuestToHost::Output {
                    stderr,
                    truncated,
                    line,
                } => on_output(stderr, truncated, line),
                GuestToHost::Exit { status } => break status,
                _ => bail!("guest execution failed"),
            }
        };
        self.release(vm, id, stream, deadline)?;
        Ok(status)
    }
    #[cfg(all(test, target_os = "macos"))]
    pub fn check_output(&mut self, canaries: &[Vec<u8>]) {
        use std::io::Read;
        let mut child = self.child.lock().unwrap();
        assert!(child.child.try_wait().unwrap().is_some());
        let mut bytes = Vec::new();
        child
            .child
            .stdout
            .take()
            .unwrap()
            .chain(child.child.stderr.take().unwrap())
            .take(65537)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(
            bytes.len() <= 65536,
            "helper output exceeds verification bound"
        );
        for canary in canaries {
            crate::l3_tests::check_private_output(&bytes, canary);
        }
    }
    pub fn stop(&mut self, deadline: Instant, workspace: &Path, extraction: bool) -> Termination {
        if self.xpc.is_none() {
            self.xpc = observe_xpc(workspace);
        }
        let grace = (Instant::now() + Duration::from_millis(1300)).min(deadline);
        let stopped = self.wire.stop(grace);
        loop {
            let (pid, status) = {
                let mut child = self.child.lock().unwrap();
                (child.child.id(), child.child.try_wait())
            };
            if let Ok(Some(status)) = status {
                let a = !atomium_runtime::process_group_alive(pid.into());
                let b =
                    (stopped && status.success()) || observed_gone(self.xpc, workspace, extraction);
                if a && b || Instant::now() >= deadline {
                    return Termination::new(self.generation, a, b);
                }
            } else if Instant::now() >= grace {
                if let Some(i) = self
                    .identity
                    .filter(|i| i.alive() && unsafe { libc::getpgid(i.pid) } == i.pid)
                {
                    unsafe {
                        libc::kill(-i.pid, libc::SIGKILL);
                    }
                }
            }
            if Instant::now() >= deadline {
                return Termination::new(self.generation, false, false);
            }
            std::thread::sleep(Duration::from_millis(8));
        }
    }
}

fn wait_read(stream: &UnixStream, end: Instant, revoked: impl Fn() -> bool) -> Result<()> {
    poll_read(stream, end, || {
        if revoked() {
            Err(interrupted())
        } else {
            Ok(())
        }
    })
}
fn poll_read(
    stream: &UnixStream,
    end: Instant,
    mut check: impl FnMut() -> Result<()>,
) -> Result<()> {
    loop {
        check()?;
        let left = end.saturating_duration_since(Instant::now());
        ensure!(!left.is_zero(), "VM operation deadline");
        let mut fd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut fd, 1, left.as_millis().min(20) as i32) };
        if rc > 0 {
            return Ok(());
        }
        if rc < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error().into());
        }
    }
}

#[cfg(target_os = "macos")]
fn holders(path: &Path) -> Option<Vec<i32>> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    unsafe extern "C" {
        fn proc_listpidspath(
            kind: u32,
            info: u32,
            path: *const libc::c_char,
            flags: u32,
            buffer: *mut libc::c_void,
            size: i32,
        ) -> i32;
    }
    let name = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut ids = [0i32; 256];
    let n = unsafe {
        proc_listpidspath(
            1,
            0,
            name.as_ptr(),
            0,
            ids.as_mut_ptr().cast(),
            std::mem::size_of_val(&ids) as i32,
        )
    };
    if n < 0 || n as usize >= std::mem::size_of_val(&ids) || n % 4 != 0 {
        return None;
    }
    Some(ids[..n as usize / 4].to_vec())
}
pub(super) fn unheld(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        holders(path).is_some_and(|pids| pids.is_empty())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

pub(super) fn owns_executable(pid: i32, executable: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let mut path = [0; 4096];
        let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if n <= 0 {
            return false;
        }
        let actual = Path::new(std::ffi::OsStr::from_bytes(&path[..n as usize]));
        std::fs::metadata(actual).is_ok_and(|a| {
            std::fs::symlink_metadata(executable)
                .is_ok_and(|b| b.is_file() && (a.dev(), a.ino()) == (b.dev(), b.ino()))
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, executable);
        false
    }
}

#[cfg(target_os = "macos")]
pub(super) fn observe_xpc(workspace: &Path) -> Option<Identity> {
    let mut hits = holders(workspace)?.into_iter().filter_map(|pid| {
        let mut path = [0u8; 4096];
        let len = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if len <= 0 {
            return None;
        }
        path[..len as usize]
            .ends_with(b"/com.apple.Virtualization.VirtualMachine")
            .then(|| Identity::current(pid))
            .flatten()
    });
    let identity = hits.next()?;
    hits.next().is_none().then_some(identity)
}
#[cfg(not(target_os = "macos"))]
pub(super) fn observe_xpc(_: &Path) -> Option<Identity> {
    None
}
pub(super) fn observed_gone(xpc: Option<Identity>, workspace: &Path, extraction: bool) -> bool {
    #[cfg(target_os = "macos")]
    {
        xpc.is_some_and(Identity::gone) && media_unheld(workspace, extraction).unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (xpc, workspace, extraction);
        false
    }
}

#[cfg(target_os = "macos")]
fn media_unheld(workspace: &Path, extraction: bool) -> io::Result<bool> {
    let dir = workspace.parent().expect("VM lease directory");
    for name in [
        "workspace.ext4",
        "Image",
        "initrd.gz",
        "overlay",
        "home",
        "atomium-vm-host",
    ] {
        if extraction && matches!(name, "overlay" | "home") {
            continue;
        }
        let path = dir.join(name);
        if !std::fs::symlink_metadata(&path)?.is_file()
            || !holders(&path).is_some_and(|pids| pids.is_empty())
        {
            return Ok(false);
        }
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == "tools.img"
            && !holders(&entry.path()).is_some_and(|pids| pids.is_empty())
        {
            return Ok(false);
        }
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("vm-artifacts-")
        {
            if !entry.file_type()?.is_dir() {
                return Ok(false);
            }
            for sealed in std::fs::read_dir(entry.path())? {
                let file = sealed?;
                if !file.file_type()?.is_file()
                    || !holders(&file.path()).is_some_and(|pids| pids.is_empty())
                {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}
