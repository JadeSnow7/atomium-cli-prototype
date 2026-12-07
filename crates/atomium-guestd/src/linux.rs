use crate::{BootConfig, CONTROL_PORT, GATEWAY_PORT, PORTAL_PORT, STORAGE_PORT};
use atomium_vm_proto::{
    read_frame, timed_socket::TimedSocket, write_frame, GuestToHost, HostToGuest, VmMode,
};
use std::time::Duration;
use std::{
    fs, io, mem,
    net::TcpListener,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, FileTypeExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicI32, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
fn checked(n: i32) -> io::Result<i32> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}
fn busybox(args: &[&str]) -> io::Result<()> {
    if Command::new("/bin/busybox").args(args).status()?.success() {
        Ok(())
    } else {
        Err(io::Error::other("guest initialization command failed"))
    }
}
fn socket() -> io::Result<fs::File> {
    Ok(unsafe {
        fs::File::from_raw_fd(checked(libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
        ))?)
    })
}
fn address(cid: u32, port: u32) -> libc::sockaddr_vm {
    let mut a: libc::sockaddr_vm = unsafe { mem::zeroed() };
    a.svm_family = libc::AF_VSOCK as _;
    a.svm_cid = cid;
    a.svm_port = port;
    a
}
fn listen(port: u32) -> io::Result<fs::File> {
    let f = socket()?;
    let a = address(u32::MAX, port);
    unsafe {
        checked(libc::bind(
            f.as_raw_fd(),
            (&a as *const libc::sockaddr_vm).cast(),
            size_of_val(&a) as _,
        ))?;
        checked(libc::listen(f.as_raw_fd(), 32))?;
    }
    Ok(f)
}
fn connect(port: u32) -> io::Result<UnixStream> {
    let f = socket()?;
    let a = address(2, port);
    unsafe {
        checked(libc::connect(
            f.as_raw_fd(),
            (&a as *const libc::sockaddr_vm).cast(),
            size_of_val(&a) as _,
        ))?;
    }
    let fd: std::os::fd::OwnedFd = f.into();
    Ok(UnixStream::from(fd))
}
static BRIDGES: AtomicUsize = AtomicUsize::new(0);
struct BridgePermit;
impl Drop for BridgePermit {
    fn drop(&mut self) {
        BRIDGES.fetch_sub(1, Ordering::SeqCst);
    }
}
fn bridge_permit() -> Option<BridgePermit> {
    let mut n = BRIDGES.load(Ordering::SeqCst);
    while n < 32 {
        match BRIDGES.compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Some(BridgePermit),
            Err(current) => n = current,
        }
    }
    None
}
fn bridges() -> io::Result<()> {
    let proxy = TcpListener::bind("127.0.0.1:9180")?;
    let portal = UnixListener::bind("/run/atomium/portal.sock")?;
    busybox(&["chmod", "666", "/run/atomium/portal.sock"])?;
    std::thread::spawn(move || {
        for connection in proxy.incoming() {
            match connection {
                Ok(s) => {
                    let Some(permit) = bridge_permit() else {
                        continue;
                    };
                    std::thread::spawn(move || {
                        let _permit = permit;
                        use std::os::fd::IntoRawFd;
                        let result = connect(GATEWAY_PORT).and_then(|peer| {
                            crate::bridge(unsafe { UnixStream::from_raw_fd(s.into_raw_fd()) }, peer)
                        });
                        if result.is_err() {
                            eprintln!("gateway bridge failed");
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });
    std::thread::spawn(move || {
        for connection in portal.incoming() {
            match connection {
                Ok(s) => {
                    let Some(permit) = bridge_permit() else {
                        continue;
                    };
                    std::thread::spawn(move || {
                        let _permit = permit;
                        if connect(PORTAL_PORT)
                            .and_then(|peer| crate::bridge(s, peer))
                            .is_err()
                        {
                            eprintln!("portal bridge failed");
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });
    Ok(())
}
/// This filter checks the audit architecture before inspecting socket arguments.
pub fn restrict_agent(cap_last_cap: u32) -> io::Result<()> {
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    let statement = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |k, jt, jf| libc::sock_filter {
        code: 0x15,
        jt,
        jf,
        k,
    };
    let mut ops = [
        statement(0x20, 4),
        jump(ARCH, 1, 0),
        statement(6, 0x80000000),
        statement(0x20, 0),
        #[cfg(target_arch = "x86_64")]
        libc::sock_filter {
            code: 0x45,
            jt: 0,
            jf: 1,
            k: 0x40000000,
        },
        #[cfg(target_arch = "x86_64")]
        statement(6, 0x80000000),
        jump(libc::SYS_io_uring_setup as _, 0, 1),
        statement(6, 0x00050000 | libc::EPERM as u32),
        jump(libc::SYS_socket as _, 0, 3),
        statement(0x20, 16),
        jump(libc::AF_VSOCK as _, 0, 1),
        statement(6, 0x00050000 | libc::EPERM as u32),
        statement(6, 0x7fff0000),
    ];
    let filter = libc::sock_fprog {
        len: ops.len() as _,
        filter: ops.as_mut_ptr(),
    };
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Caps {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = Header {
        version: 0x20080522,
        pid: 0,
    };
    let caps = [
        Caps {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        Caps {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    unsafe {
        checked(libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ))?;
        for capability in 0..=cap_last_cap {
            checked(libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0))?;
        }
        checked(libc::setgroups(0, std::ptr::null()))?;
        checked(libc::setgid(1000))?;
        checked(libc::setuid(1000))?;
        checked(libc::syscall(libc::SYS_capset, &header, caps.as_ptr()) as _)?;
        checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        checked(libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &filter,
        ))?;
    }
    Ok(())
}
static QUIESCING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static CHILD: AtomicI32 = AtomicI32::new(0);
extern "C" fn signal_forward(signal: i32) {
    let pid = CHILD.load(Ordering::SeqCst);
    if pid > 0 {
        unsafe {
            libc::kill(-pid, signal);
        }
    }
}
fn forward_pipe(
    pipe: impl std::io::Read,
    stderr: bool,
    writer: Arc<Mutex<Option<fs::File>>>,
    generation: u64,
) {
    let mut reader =
        std::io::BufReader::with_capacity(atomium_vm_proto::MAX_OUTPUT_LINE_BYTES, pipe);
    let max = atomium_vm_proto::MAX_OUTPUT_STREAM_BYTES + atomium_vm_proto::MAX_OUTPUT_LINE_BYTES;
    let mut forwarded = 0usize;
    while let Ok(Some((truncated, line))) = atomium_vm_proto::read_bounded_output_line(&mut reader)
    {
        let prospective = forwarded.saturating_add(line.len().saturating_add(1));
        if prospective > max {
            break;
        }
        forwarded = prospective;
        let mut guard = writer.lock().expect("output writer lock");
        let Some(file) = guard.as_ref() else {
            break;
        };
        let mut stream = TimedSocket::new(file, Duration::from_secs(5));
        if write_frame(
            &mut stream,
            generation,
            &GuestToHost::Output {
                stderr,
                truncated,
                line,
            },
        )
        .is_err()
        {
            *guard = None;
            break;
        }
    }
    let mut sink = [0u8; 8192];
    while std::io::Read::read(&mut reader, &mut sink).unwrap_or(0) > 0 {}
}

fn execute(
    argv: &[String],
    env: &std::collections::HashMap<String, String>,
    output: Option<(&fs::File, u64)>,
) -> io::Result<i32> {
    atomium_vm_proto::validate_exec_command(argv, env)?;
    // Read before pre_exec so the post-fork hook uses only syscalls.
    let cap_last_cap: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse()
        .map_err(io::Error::other)?;
    let writer = output
        .as_ref()
        .map(|(sock, _)| sock.try_clone().map(|f| Arc::new(Mutex::new(Some(f)))))
        .transpose()?;
    let stdio = || {
        if writer.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        }
    };
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .env_clear()
        .envs(env)
        .env("HOME", "/home/agent")
        .env("PATH", "/opt/tools/bin:/bin:/usr/bin")
        .env("HTTP_PROXY", "http://127.0.0.1:9180")
        .env("BROWSER", "/bin/xdg-open")
        .env("ATOMIUM_PORTAL_SOCKET", "/run/atomium/portal.sock")
        .env("HTTPS_PROXY", "http://127.0.0.1:9180")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .current_dir("/workspace/tree")
        .stdin(Stdio::null())
        .stdout(stdio())
        .stderr(stdio());
    unsafe {
        command.pre_exec(move || {
            checked(libc::setpgid(0, 0))?;
            checked(libc::setrlimit(
                libc::RLIMIT_CORE,
                &libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                },
            ))?;
            restrict_agent(cap_last_cap)
        });
    }
    let mut child = command.spawn()?;
    let mut stdout_thread = None;
    let mut stderr_thread = None;
    if let (Some((_, generation)), Some(writer)) = (output, writer) {
        if let Some(out) = child.stdout.take() {
            let shared = Arc::clone(&writer);
            stdout_thread = Some(std::thread::spawn(move || {
                forward_pipe(out, false, shared, generation)
            }));
        }
        if let Some(err) = child.stderr.take() {
            let shared = Arc::clone(&writer);
            stderr_thread = Some(std::thread::spawn(move || {
                forward_pipe(err, true, shared, generation)
            }));
        }
    }
    CHILD.store(child.id() as _, Ordering::SeqCst);
    if QUIESCING.load(Ordering::SeqCst) {
        signal_forward(libc::SIGKILL);
    }
    let status = child.wait()?;
    // Descendants remain in this process group after the direct child exits.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    CHILD.store(0, Ordering::SeqCst);
    stop_writers()?;
    loop {
        let n = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if n <= 0 {
            break;
        }
    }
    if let Some(handle) = stdout_thread {
        let _ = handle.join();
    }
    if let Some(handle) = stderr_thread {
        let _ = handle.join();
    }
    Ok(status.code().unwrap_or(128))
}
fn check_swap() -> io::Result<()> {
    // Kernels built without swap support omit /proc/swaps entirely.
    match fs::read_to_string("/proc/swaps") {
        Ok(table) if table.lines().nth(1).is_none() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(io::Error::other("guest swap is active")),
        Err(e) => Err(e),
    }
}

fn project_credential(relative: &str, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if relative.len() > 1024
        || relative
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == ".." || c.chars().any(char::is_control))
    {
        return Err(io::Error::other("invalid projection path"));
    }
    // PID 1 runs this once, before any untrusted process. HOME itself is tmpfs.
    let dir = "/run/atomium/cred";
    fs::create_dir(dir)?;
    busybox(&[
        "mount",
        "-t",
        "tmpfs",
        "-o",
        "mode=0755,nodev,nosuid,noexec",
        "tmpfs",
        dir,
    ])?;
    let file = "/run/atomium/cred/snapshot";
    {
        let mut handle = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(file)?;
        handle.write_all(contents)?;
        unsafe {
            checked(libc::fchown(handle.as_raw_fd(), 1000, 1000))?;
        }
    }
    busybox(&["mount", "-o", "remount,ro,nodev,nosuid,noexec", dir])?;
    if !read_only(c"/run/atomium/cred")? {
        return Err(io::Error::other("writable projection"));
    }
    let target = Path::new("/home/agent").join(relative);
    let parent = target.parent().expect("home path");
    fs::create_dir_all(parent)?;
    for dir in parent
        .ancestors()
        .take_while(|p| *p != Path::new("/home/agent"))
    {
        busybox(&["chown", "1000:1000", dir.to_str().expect("UTF-8 home")])?;
    }
    // The bind target cannot be unlinked or replaced by its owner while mounted.
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&target)?;
    let target = target.to_str().expect("UTF-8 projection path");
    busybox(&["mount", "-o", "bind", file, target])?;
    busybox(&["mount", "-o", "remount,bind,ro,nodev,nosuid,noexec", target])?;
    match fs::OpenOptions::new().write(true).open(target) {
        Err(e) if e.raw_os_error() == Some(libc::EROFS) => Ok(()),
        _ => Err(io::Error::other("projection write was not read-only")),
    }
}

fn mount_workspace(config: &BootConfig, generation: u64, initialize: bool) -> io::Result<bool> {
    if generation != config.disk_generation || initialize && !config.initialize {
        return Err(io::Error::other("disk authority mismatch"));
    }
    let path = "/dev/vda";
    if !fs::metadata(path)?.file_type().is_block_device() {
        return Err(io::Error::other("workspace is not block device"));
    }
    if initialize {
        let empty = crate::device_is_zero(&mut fs::File::open(path)?)?;
        if !config.allow_format(generation, true, empty) {
            return Err(io::Error::other("format denied"));
        }
        if !Command::new("/bin/mke2fs")
            .args(["-q", "-t", "ext4", path])
            .status()?
            .success()
        {
            return Err(io::Error::other("format failed"));
        }
    }
    busybox(&[
        "mount",
        "-t",
        "ext4",
        "-o",
        config.mount_options(),
        path,
        "/workspace",
    ])?;
    if config.mode == VmMode::Run {
        fs::create_dir_all("/workspace/tree")?;
        busybox(&["chown", "1000:1000", "/workspace/tree"])?;
    }
    Ok(config.mode == VmMode::ReadOnlyExtract)
}
fn read_only(path: &std::ffi::CStr) -> io::Result<bool> {
    let mut status: libc::statvfs = unsafe { mem::zeroed() };
    unsafe {
        checked(libc::statvfs(path.as_ptr(), &mut status))?;
    }
    Ok(status.f_flag & libc::ST_RDONLY != 0)
}
fn stop_writers() -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
        let mut found = false;
        for entry in fs::read_dir("/proc")? {
            let path = entry?.path();
            let Some(pid) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.parse::<i32>().ok())
            else {
                continue;
            };
            let status = match fs::read_to_string(path.join("status")) {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if status.lines().any(|line| {
                line.strip_prefix("Uid:")
                    .is_some_and(|uids| uids.split_whitespace().any(|id| id == "1000"))
            }) {
                found = true;
                if unsafe { libc::kill(pid, libc::SIGKILL) } < 0
                    && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        if !found {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "writers remain"));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
fn inspect_storage() -> io::Result<GuestToHost> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let line = mounts
        .lines()
        .find(|line| line.split_whitespace().nth(4) == Some("/workspace"))
        .ok_or_else(|| io::Error::other("workspace mount missing"))?;
    let options = line
        .split(" - ")
        .nth(1)
        .and_then(|s| s.split_whitespace().nth(2))
        .ok_or_else(|| io::Error::other("mount metadata missing"))?;
    let fd = unsafe {
        libc::open(
            c"/workspace".as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600,
        )
    };
    let write_errno = if fd < 0 {
        io::Error::last_os_error()
            .raw_os_error()
            .ok_or_else(|| io::Error::other("write errno missing"))?
    } else {
        unsafe {
            libc::close(fd);
        }
        0
    };
    Ok(GuestToHost::StorageStatus {
        root_read_only: read_only(c"/")?,
        block_read_only: fs::read_to_string("/sys/class/block/vda/ro")?.trim() == "1",
        mount_read_only: read_only(c"/workspace")?,
        noload: options
            .split(',')
            .any(|s| s == "noload" || s == "norecovery"),
        write_errno,
    })
}
#[derive(Default)]
struct WorkspaceState {
    executed: bool,
    mounted: bool,
    imported: bool,
    frozen: bool,
}
fn browser_m0_mount_namespace() -> io::Result<()> {
    unsafe {
        checked(libc::unshare(libc::CLONE_NEWNS))?;
        checked(libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ))?;
        // Move the complete read-only tree to the namespace root. Keeping the
        // original mount object lets fs.root and namespace root agree for UserNS.
        let root = checked(libc::open(
            c"/opt/browser".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        ))?;
        let moved = libc::mount(
            c"/opt/browser".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_MOVE,
            std::ptr::null(),
        );
        if moved < 0 {
            libc::close(root);
            return Err(io::Error::last_os_error());
        }
        let changed = libc::fchdir(root);
        libc::close(root);
        checked(changed)?;
        checked(libc::chroot(c".".as_ptr()))?;
        checked(libc::chdir(c"/".as_ptr()))?;
    }
    Ok(())
}

fn browser_m0_userns_canary() -> io::Result<()> {
    use serde_json::json;
    let combined = std::env::args().nth(2).as_deref() == Some("combined");
    let flags = libc::CLONE_NEWUSER
        | if combined {
            libc::CLONE_NEWPID | libc::CLONE_NEWNET
        } else {
            0
        };
    let pid = unsafe { libc::syscall(libc::SYS_clone, flags | libc::SIGCHLD, 0, 0, 0, 0) };
    if pid < 0 {
        println!(
            "{}",
            json!({"stage":"first_clone","errno":io::Error::last_os_error().raw_os_error(),"combined":combined})
        );
        return Ok(());
    }
    if pid == 0 {
        let result = (|| -> io::Result<serde_json::Value> {
            let mut steps = Vec::new();
            for (path, contents) in [
                ("/proc/self/setgroups", "deny"),
                ("/proc/self/gid_map", "0 1000 1"),
                ("/proc/self/uid_map", "0 1000 1"),
            ] {
                match fs::write(path, contents) {
                    Ok(()) => steps.push(path),
                    Err(error) => {
                        return Ok(
                            json!({"stage":path,"errno":error.raw_os_error(),"completed":steps,"combined":combined}),
                        )
                    }
                }
            }
            #[repr(C)]
            struct Header {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            struct Caps {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let header = Header {
                version: 0x20080522,
                pid: 0,
            };
            let caps = [
                Caps {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                },
                Caps {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                },
            ];
            if unsafe { libc::syscall(libc::SYS_capset, &header, caps.as_ptr()) } < 0 {
                return Ok(
                    json!({"stage":"drop_caps","errno":io::Error::last_os_error().raw_os_error(),"combined":combined}),
                );
            }
            let second = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
            Ok(
                json!({"stage":"second_unshare","errno":if second==0 {None}else{io::Error::last_os_error().raw_os_error()},"success":second==0,"combined":combined}),
            )
        })();
        match result {
            Ok(value) => println!("{value}"),
            Err(error) => println!(
                "{}",
                json!({"stage":"probe_error","errno":error.raw_os_error()})
            ),
        }
        unsafe {
            libc::_exit(0);
        }
    }
    checked(unsafe { libc::waitpid(pid as i32, std::ptr::null_mut(), 0) })?;
    Ok(())
}

fn browser_m0_denial_canary() -> io::Result<()> {
    let raw = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw >= 0 {
        unsafe {
            libc::close(raw);
        }
        return Err(io::Error::other("vsock unexpectedly allowed"));
    }
    let vsock_errno = io::Error::last_os_error().raw_os_error();
    let write = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open("/usr/atomium-denial-canary");
    let write_errno = write.as_ref().err().and_then(io::Error::raw_os_error);
    let mounts = fs::read_to_string("/proc/self/mounts")?;
    let has_mount = |path: &str, size: &str| {
        mounts.lines().any(|line| {
            let f = line.split_whitespace().collect::<Vec<_>>();
            f.len() >= 4 && f[1] == path && f[2] == "tmpfs" && f[3].split(',').any(|o| o == size)
        })
    };
    let shm_tmpfs = has_mount("/dev/shm", "size=262144k");
    let profile_tmpfs = has_mount("/run/browser-profile", "size=131072k");
    let usr_read_only = read_only(c"/usr")?;
    if vsock_errno != Some(libc::EPERM)
        || write_errno != Some(libc::EROFS)
        || !shm_tmpfs
        || !profile_tmpfs
        || !usr_read_only
    {
        return Err(io::Error::other(
            "active browser namespace boundary denial missing",
        ));
    }
    println!(
        "{}",
        serde_json::json!({"vsock_errno":vsock_errno,"write_errno":write_errno,"usr_read_only":usr_read_only,"shm_tmpfs":shm_tmpfs,"shm_limit_bytes":256u64<<20,"profile_tmpfs":profile_tmpfs,"profile_limit_bytes":128u64<<20})
    );
    Ok(())
}

fn browser_m0_renderers(browser: u32, candidates: &[u32]) -> io::Result<serde_json::Value> {
    use serde_json::json;
    use std::os::unix::fs::MetadataExt;
    let field = |status: &str, key: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .map(str::trim)
            .map(str::to_owned)
    };
    let browser_status = fs::read_to_string(format!("/proc/{browser}/status"))?;
    let browser_userns = fs::metadata(format!("/proc/{browser}/ns/user"))?.ino();
    let browser_map = fs::read_to_string(format!("/proc/{browser}/uid_map"))?;
    let outer_filters: u64 = field(&browser_status, "Seccomp_filters:")
        .ok_or_else(|| io::Error::other("browser filter count missing"))?
        .parse()
        .map_err(io::Error::other)?;
    let mut renderers = Vec::new();
    for &pid in candidates {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        let mut ancestor = pid;
        let mut descendant = false;
        for _ in 0..32 {
            let ancestor_status = fs::read_to_string(format!("/proc/{ancestor}/status"))?;
            let parent: u32 = field(&ancestor_status, "PPid:")
                .ok_or_else(|| io::Error::other("renderer parent missing"))?
                .parse()
                .map_err(io::Error::other)?;
            if parent == browser {
                descendant = true;
                break;
            }
            if parent <= 1 {
                break;
            }
            ancestor = parent;
        }
        let userns = fs::metadata(format!("/proc/{pid}/ns/user"))?.ino();
        let uid_map = fs::read_to_string(format!("/proc/{pid}/uid_map"))?;
        let mapping = uid_map
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let mapping_valid =
            mapping.len() == 3 && mapping[1] == 1000 && mapping[2] == 1 && uid_map != browser_map;
        let filters: u64 = field(&status, "Seccomp_filters:")
            .ok_or_else(|| io::Error::other("renderer filter count missing"))?
            .parse()
            .map_err(io::Error::other)?;
        let host_uid_1000 = field(&status, "Uid:")
            .is_some_and(|uids| uids.split_whitespace().all(|uid| uid == "1000"));
        let nnp = field(&status, "NoNewPrivs:") == Some("1".into());
        let zero_caps = field(&status, "CapEff:") == Some("0000000000000000".into());
        let seccomp = field(&status, "Seccomp:") == Some("2".into());
        if !descendant
            || userns == browser_userns
            || !mapping_valid
            || !host_uid_1000
            || !nnp
            || !zero_caps
            || !seccomp
            || filters <= outer_filters
        {
            return Err(io::Error::other(json!({"reason":"Chromium renderer identity or sandbox evidence failed","descendant":descendant,"different_userns":userns!=browser_userns,"uid_map":mapping,"host_uid_1000":host_uid_1000,"nnp":nnp,"zero_caps":zero_caps,"seccomp":seccomp,"filters":filters,"outer_filters":outer_filters}).to_string()));
        }
        renderers.push(json!({"browser_descendant":descendant,"different_userns":true,"uid_map":mapping,"host_uid_1000":host_uid_1000,"seccomp_filters":filters,"outer_filters":outer_filters,"nnp":nnp,"zero_caps":zero_caps,"seccomp":seccomp}));
    }
    if renderers.is_empty() {
        return Err(io::Error::other("Chromium renderer missing"));
    }
    Ok(json!({"browser_alive":true,"renderer_count":renderers.len(),"renderers":renderers}))
}

fn browser_m0_memory_counters(path: &str, fields: &[&str]) -> io::Result<serde_json::Value> {
    let text = fs::read_to_string(path)?;
    let mut values = serde_json::Map::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let name = parts
            .next()
            .expect("kernel counter name")
            .trim_end_matches(':');
        if fields.contains(&name) {
            let value: u64 = parts
                .next()
                .ok_or_else(|| io::Error::other("kernel counter missing"))?
                .parse()
                .map_err(io::Error::other)?;
            values.insert(name.into(), value.into());
        }
    }
    Ok(values.into())
}

fn browser_m0_meminfo() -> io::Result<serde_json::Value> {
    browser_m0_memory_counters(
        "/proc/meminfo",
        &[
            "MemTotal",
            "MemFree",
            "MemAvailable",
            "Buffers",
            "Cached",
            "SwapCached",
            "Active(anon)",
            "Inactive(anon)",
            "Active(file)",
            "Inactive(file)",
            "AnonPages",
            "Mapped",
            "Shmem",
            "Slab",
            "SReclaimable",
            "SUnreclaim",
            "KernelStack",
            "PageTables",
            "Percpu",
            "Unevictable",
            "Mlocked",
            "VmallocUsed",
            "CmaTotal",
            "CmaFree",
        ],
    )
}

fn browser_m0_memory(browser: u32) -> io::Result<serde_json::Value> {
    use serde_json::json;
    use std::collections::BTreeMap;
    let mut parents = BTreeMap::new();
    let mut vanished = 0;
    let mut kernel_threads = 0;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let status = match fs::read_to_string(entry.path().join("status")) {
            Ok(status) => status,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                vanished += 1;
                continue;
            }
            Err(error) => return Err(error),
        };
        if status.lines().any(|line| {
            line.strip_prefix("Kthread:")
                .is_some_and(|v| v.trim() == "1")
        }) {
            kernel_threads += 1;
            continue;
        }
        let parent: u32 = status
            .lines()
            .find_map(|s| s.strip_prefix("PPid:"))
            .ok_or_else(|| io::Error::other("process parent missing"))?
            .trim()
            .parse()
            .map_err(io::Error::other)?;
        parents.insert(pid, parent);
    }
    let mut groups: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    let mut unreadable: BTreeMap<i32, u64> = BTreeMap::new();
    for &pid in parents.keys() {
        let mut ancestor = pid;
        let mut in_browser = false;
        while ancestor != 0 {
            if ancestor == browser {
                in_browser = true;
                break;
            }
            let Some(&parent) = parents.get(&ancestor) else {
                break;
            };
            if parent == ancestor {
                return Err(io::Error::other("process parent cycle"));
            }
            ancestor = parent;
        }
        let role = if pid == browser {
            "browser"
        } else if in_browser {
            // Process titles are used only to select a fixed role. Raw titles never leave the Guest.
            let cmdline = match fs::read(format!("/proc/{pid}/cmdline")) {
                Ok(bytes) => bytes,
                Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                    vanished += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let title = String::from_utf8_lossy(&cmdline);
            if title.contains("--type=renderer") {
                "renderer"
            } else if title.contains("--type=zygote") {
                "zygote"
            } else if title.contains("--type=gpu-process") {
                "gpu"
            } else if title.contains("--type=utility") {
                "utility"
            } else {
                "browser_other"
            }
        } else {
            "guest_other"
        };
        let counters = match browser_m0_memory_counters(
            &format!("/proc/{pid}/smaps_rollup"),
            &[
                "Rss",
                "Pss",
                "Pss_Anon",
                "Pss_File",
                "Pss_Shmem",
                "Private_Clean",
                "Private_Dirty",
                "Swap",
                "SwapPss",
            ],
        ) {
            Ok(counters) => counters,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                vanished += 1;
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                *unreadable
                    .entry(
                        error
                            .raw_os_error()
                            .ok_or_else(|| io::Error::other("missing proc errno"))?,
                    )
                    .or_default() += 1;
                continue;
            }
            Err(error) => return Err(error),
        };
        let totals = groups.entry(role).or_default();
        *totals.entry("process_count".into()).or_default() += 1;
        for (key, value) in counters.as_object().expect("counter object") {
            *totals.entry(key.clone()).or_default() += value.as_u64().expect("numeric counter");
        }
    }
    Ok(json!({"meminfo_kib":browser_m0_meminfo()?,
        "vmstat":browser_m0_memory_counters("/proc/vmstat", &["nr_free_pages", "nr_file_pages", "nr_anon_pages", "nr_shmem", "nr_slab_reclaimable", "nr_slab_unreclaimable", "pgfault", "pgmajfault", "pswpin", "pswpout", "pgpgin", "pgpgout"] )?,
        "process_groups_kib":groups,"smaps_permission_denied_by_errno":unreadable,"vanished_processes":vanished,"excluded_kernel_threads":kernel_threads,
        "accounting":"role PSS sums apportion shared mappings; role RSS double-counts shared mappings; meminfo fields overlap and must not be summed; vmstat nr_* counts pages, other vmstat fields are cumulative counters"}))
}

// The fixture runs only in the dedicated image/profile selected by the trusted helper.
fn browser_m0(socket: &fs::File, generation: u64, deny_userns: bool) -> io::Result<()> {
    use serde_json::{json, Value};
    use std::io::{BufReader, Read, Write};
    fs::write(
        "/proc/sys/user/max_user_namespaces",
        if deny_userns { "0" } else { "64" },
    )?;
    let cap_last_cap: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse()
        .map_err(io::Error::other)?;
    let (mut commands, command_child) = UnixStream::pair()?;
    let (mut responses, response_child) = UnixStream::pair()?;
    responses.set_read_timeout(Some(Duration::from_secs(15)))?;
    commands.set_write_timeout(Some(Duration::from_secs(5)))?;
    // Move sources away from fd 3/4 before mapping either destination.
    let read_fd = unsafe {
        checked(libc::fcntl(
            command_child.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            10,
        ))?
    };
    let write_fd = unsafe {
        checked(libc::fcntl(
            response_child.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            10,
        ))?
    };
    let log = fs::File::create("/run/browser-stderr")?;
    let profile = if deny_userns { "negative" } else { "active" };
    let profile_arg = format!("--user-data-dir=/run/browser-profile/{profile}");
    let mut command = Command::new("/usr/lib/chromium/chromium");
    command
        .args([
            "--headless=new",
            "--ozone-platform=headless",
            "--remote-debugging-pipe",
            &profile_arg,
            "--disable-gpu",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-default-apps",
            "--disable-extensions",
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1280,800",
            "about:blank",
        ])
        .env_clear()
        .env("HOME", "/home/agent")
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log));
    unsafe {
        command.pre_exec(move || {
            browser_m0_mount_namespace()?;
            checked(libc::setpgid(0, 0))?;
            checked(libc::dup2(read_fd, 3))?;
            checked(libc::dup2(write_fd, 4))?;
            checked(libc::fcntl(3, libc::F_SETFD, 0))?;
            checked(libc::fcntl(4, libc::F_SETFD, 0))?;
            checked(libc::syscall(
                libc::SYS_close_range,
                5u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) as _)?;
            checked(libc::setrlimit(
                libc::RLIMIT_CORE,
                &libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                },
            ))?;
            restrict_agent(cap_last_cap)
        });
    }
    let pre_browser_meminfo = browser_m0_meminfo()?;
    let spawned = command.spawn();
    unsafe {
        libc::close(read_fd);
        libc::close(write_fd);
    }
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            return write_frame(
                &mut TimedSocket::new(socket, Duration::from_secs(5)),
                generation,
                &GuestToHost::BrowserM0Result {
                    report: json!({"failure":"Chromium spawn/pre_exec rejected","errno":error.raw_os_error()}),
                },
            )
        }
    };
    drop(command_child);
    drop(response_child);
    CHILD.store(child.id() as _, Ordering::SeqCst);
    let mut responses = BufReader::new(&mut responses);
    let mut next_id = 0u64;
    let mut cdp = |method: &str, params: Value, session: Option<&str>| -> io::Result<Value> {
        next_id += 1;
        let mut request = json!({"id":next_id,"method":method,"params":params});
        if let Some(session) = session {
            request["sessionId"] = json!(session);
        }
        let bytes = serde_json::to_vec(&request).map_err(io::Error::other)?;
        commands.write_all(&bytes)?;
        commands.write_all(&[0])?;
        loop {
            let mut bytes = Vec::new();
            loop {
                let mut byte = [0];
                responses.read_exact(&mut byte)?;
                if byte[0] == 0 {
                    break;
                }
                if bytes.len() >= 8 << 20 {
                    return Err(io::Error::other("CDP fixture frame limit"));
                }
                bytes.push(byte[0]);
            }
            let response: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if response["id"] == next_id {
                if response.get("error").is_some() {
                    return Err(io::Error::other(format!("CDP method failed: {method}")));
                }
                return Ok(response["result"].clone());
            }
        }
    };
    let renderer_ids = |processes: &Value| -> io::Result<Vec<u32>> {
        processes["processInfo"]
            .as_array()
            .ok_or_else(|| io::Error::other("CDP process list missing"))?
            .iter()
            .filter(|entry| entry["type"] == "renderer")
            .map(|entry| {
                entry["id"]
                    .as_u64()
                    .and_then(|pid| u32::try_from(pid).ok())
                    .filter(|pid| *pid > 1)
                    .ok_or_else(|| io::Error::other("CDP renderer PID invalid"))
            })
            .collect()
    };
    let mut reached_ready = false;
    let measured = (|| -> io::Result<Value> {
        let version = cdp("Browser.getVersion", json!({}), None)?;
        let targets = cdp("Target.getTargets", json!({}), None)?;
        let target = targets["targetInfos"]
            .as_array()
            .and_then(|a| {
                a.iter()
                    .find(|t| t["url"] == "about:blank" && t["type"] == "page")
            })
            .and_then(|t| t["targetId"].as_str())
            .ok_or_else(|| io::Error::other("about:blank target missing"))?;
        reached_ready = true;
        if deny_userns {
            return Err(io::Error::other("UserNS negative reached normal readiness"));
        }
        if !deny_userns {
            write_frame(
                &mut TimedSocket::new(socket, Duration::from_secs(5)),
                generation,
                &GuestToHost::BrowserM0Ready,
            )?;
        }
        let attached = cdp(
            "Target.attachToTarget",
            json!({"targetId":target,"flatten":true}),
            None,
        )?;
        let session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| io::Error::other("CDP session missing"))?;
        cdp("Page.enable", json!({}), Some(session))?;
        cdp(
            "Runtime.evaluate",
            json!({"expression":"1+1","returnByValue":true}),
            Some(session),
        )?;
        let frame_tree = cdp("Page.getFrameTree", json!({}), Some(session))?;
        if frame_tree["frameTree"]["frame"]["url"] != "about:blank" {
            return Err(io::Error::other("idle target is not about:blank"));
        }
        let process_info = cdp("SystemInfo.getProcessInfo", json!({}), None)?;
        let mut idle = browser_m0_renderers(child.id(), &renderer_ids(&process_info)?)?;
        idle["phase"] = json!("idle_ready");
        idle["page_url"] = json!("about:blank");
        write_frame(
            &mut TimedSocket::new(socket, Duration::from_secs(5)),
            generation,
            &GuestToHost::BrowserM0Result { report: idle },
        )?;
        let mut idle_observations = 0;
        loop {
            let request: HostToGuest = read_frame(
                &mut TimedSocket::new(socket, Duration::from_secs(120)),
                generation,
            )?;
            match request {
                HostToGuest::BrowserM0Observe => {
                    if child.try_wait()?.is_some() {
                        return Err(io::Error::other(
                            "Chromium exited during blank-page idle sample",
                        ));
                    }
                    let frame_tree = cdp("Page.getFrameTree", json!({}), Some(session))?;
                    if frame_tree["frameTree"]["frame"]["url"] != "about:blank" {
                        return Err(io::Error::other(
                            "idle target navigated away from about:blank",
                        ));
                    }
                    let process_info = cdp("SystemInfo.getProcessInfo", json!({}), None)?;
                    let mut observation =
                        browser_m0_renderers(child.id(), &renderer_ids(&process_info)?)?;
                    observation["page_url"] = json!("about:blank");
                    idle_observations += 1;
                    // The host's second observation follows its unchanged 30s RSS sample.
                    if idle_observations == 2 {
                        observation["memory"] = browser_m0_memory(child.id())?;
                        observation["memory"]["pre_browser_meminfo_kib"] =
                            pre_browser_meminfo.clone();
                    }
                    write_frame(
                        &mut TimedSocket::new(socket, Duration::from_secs(5)),
                        generation,
                        &GuestToHost::BrowserM0Result {
                            report: observation,
                        },
                    )?;
                }
                HostToGuest::BrowserM0MeasureFonts => break,
                _ => {
                    return Err(io::Error::other(
                        "unexpected blank-page idle observation request",
                    ))
                }
            }
        }
        cdp(
            "Page.navigate",
            json!({"url":"file:///opt/atomium/font-sample.html"}),
            Some(session),
        )?;
        let mut text_length = 0;
        for _ in 0..100 {
            let evaluated = cdp(
                "Runtime.evaluate",
                json!({"expression":"document.readyState === 'complete' && location.pathname === '/opt/atomium/font-sample.html' ? document.body.innerText.length : 0", "returnByValue":true}),
                Some(session),
            )?;
            text_length = evaluated["result"]["value"].as_u64().unwrap_or(0);
            if text_length > 6763 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if text_length <= 6763 {
            return Err(io::Error::other("font sample did not load"));
        }
        cdp("DOM.enable", json!({}), Some(session))?;
        cdp("CSS.enable", json!({}), Some(session))?;
        let document = cdp("DOM.getDocument", json!({}), Some(session))?;
        let mut fonts = Vec::new();
        for (id, expected) in [
            ("regular", "Noto Sans CJK SC"),
            ("bold", "Noto Sans CJK SC"),
            ("latin", "Liberation Sans"),
            ("emoji", "Noto Color Emoji"),
            ("gb2312", "Noto Sans CJK SC"),
        ] {
            let node = cdp(
                "DOM.querySelector",
                json!({"nodeId":document["root"]["nodeId"],"selector":format!("#{id}")}),
                Some(session),
            )?;
            let used = cdp(
                "CSS.getPlatformFontsForNode",
                json!({"nodeId":node["nodeId"]}),
                Some(session),
            )?;
            let matching = used["fonts"].as_array().is_some_and(|fonts| {
                !fonts.is_empty()
                    && fonts.iter().all(|f| {
                        f["familyName"]
                            .as_str()
                            .is_some_and(|name| name.contains(expected))
                            && f["glyphCount"].as_u64().unwrap_or(0) > 0
                    })
            });
            if !matching {
                return Err(io::Error::other(format!(
                    "font selection failed for {id}: {used}"
                )));
            }
            fonts.push(json!({"id":id,"selected":used["fonts"]}));
        }
        let process_info = cdp("SystemInfo.getProcessInfo", json!({}), None)?;
        let renderer_evidence = browser_m0_renderers(child.id(), &renderer_ids(&process_info)?)?;
        let screenshot = cdp(
            "Page.captureScreenshot",
            json!({"format":"png"}),
            Some(session),
        )?;
        let png = screenshot["data"]
            .as_str()
            .ok_or_else(|| io::Error::other("font screenshot missing"))?;
        for chunk in png.as_bytes().chunks(24000) {
            write_frame(
                &mut TimedSocket::new(socket, Duration::from_secs(5)),
                generation,
                &GuestToHost::Output {
                    stderr: false,
                    truncated: false,
                    line: format!(
                        "png:{}",
                        std::str::from_utf8(chunk).map_err(io::Error::other)?
                    ),
                },
            )?;
        }
        let mut listeners = 0;
        let mut ipv6_tcp_present = false;
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            match fs::read_to_string(path) {
                Ok(table) => {
                    listeners += table
                        .lines()
                        .skip(1)
                        .filter(|l| l.split_whitespace().nth(3) == Some("0A"))
                        .count();
                    if path.ends_with("tcp6") {
                        ipv6_tcp_present = true;
                    }
                }
                Err(error)
                    if path.ends_with("tcp6")
                        && error.kind() == io::ErrorKind::NotFound
                        && !Path::new("/proc/sys/net/ipv6").exists() => {}
                Err(error) => return Err(error),
            }
        }
        let mount_namespace = fs::File::open(format!("/proc/{}/ns/mnt", child.id()))?;
        let namespace_fd = mount_namespace.as_raw_fd();
        let observer_binary = fs::File::open("/init")?;
        let mut denial = Command::new(format!("/proc/self/fd/{}", observer_binary.as_raw_fd()));
        denial
            .arg("--browser-m0-denial-canary")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            denial.pre_exec(move || {
                checked(libc::setns(namespace_fd, libc::CLONE_NEWNS))?;
                checked(libc::close(namespace_fd))?;
                restrict_agent(cap_last_cap)
            });
        }
        let denial = denial.output()?;
        if !denial.status.success() || listeners != 0 {
            return Err(io::Error::other(
                "browser mount/listener/active denial evidence failed",
            ));
        }
        let denial: Value = serde_json::from_slice(&denial.stdout).map_err(io::Error::other)?;
        Ok(
            json!({"chromium":version["product"],"identity":renderer_evidence,"fonts":fonts,"swap_empty":check_swap().is_ok(),"tcp_listeners":listeners,"ipv6_tcp_present":ipv6_tcp_present,"active_denials":denial}),
        )
    })();
    if let Ok(report) = &measured {
        write_frame(
            &mut TimedSocket::new(socket, Duration::from_secs(5)),
            generation,
            &GuestToHost::BrowserM0Result {
                report: report.clone(),
            },
        )?;
        loop {
            let message: HostToGuest = read_frame(
                &mut TimedSocket::new(socket, Duration::from_secs(120)),
                generation,
            )?;
            match message {
                HostToGuest::BrowserM0Observe => {
                    if child.try_wait()?.is_some() {
                        return Err(io::Error::other("Chromium exited during idle sample"));
                    }
                    let process_info = cdp("SystemInfo.getProcessInfo", json!({}), None)?;
                    let observation =
                        browser_m0_renderers(child.id(), &renderer_ids(&process_info)?)?;
                    write_frame(
                        &mut TimedSocket::new(socket, Duration::from_secs(5)),
                        generation,
                        &GuestToHost::BrowserM0Result {
                            report: observation,
                        },
                    )?;
                }
                HostToGuest::BrowserM0Finish => break,
                _ => {
                    return Err(io::Error::other(
                        "unexpected browser fixture observation request",
                    ))
                }
            }
        }
    }
    let self_exit = if measured.is_err() {
        let deadline = std::time::Instant::now()
            + if deny_userns {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(300)
            };
        loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    } else {
        None
    };
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    if self_exit.is_none() {
        child.wait()?;
    }
    CHILD.store(0, Ordering::SeqCst);
    stop_writers()?;
    let report = match measured {
        Ok(report) if !deny_userns => report,
        Ok(_) => return Err(io::Error::other("browser started with UserNS disabled")),
        Err(error)
            if deny_userns
                && !reached_ready
                && self_exit.is_some_and(|status| !status.success()) =>
        {
            let log = fs::read_to_string("/run/browser-stderr")?;
            let sandbox_failure = log.contains("No usable sandbox")
                || log.contains("Failed to move to new namespace")
                || log.contains("Failed to unshare")
                || log.contains("zygote") && log.contains("Operation not permitted");
            if !sandbox_failure {
                return Err(io::Error::other(
                    "UserNS negative failed without Chromium sandbox diagnostic",
                ));
            }
            use std::os::unix::process::ExitStatusExt;
            json!({"denied_userns":true,"chromium_sandbox_diagnostic":sandbox_failure,"readiness_emitted":false,"self_exited":true,"exit_code":self_exit.and_then(|status|status.code()),"exit_signal":self_exit.and_then(|status|status.signal()),"failure":error.to_string()})
        }
        Err(error) => {
            use std::os::unix::process::ExitStatusExt;
            let log = fs::read_to_string("/run/browser-stderr")?;
            let mut userns_probes = Vec::new();
            for combined in [false, true] {
                let observer_binary = fs::File::open("/init")?;
                let mut probe =
                    Command::new(format!("/proc/self/fd/{}", observer_binary.as_raw_fd()));
                probe
                    .arg("--browser-m0-userns-canary")
                    .arg(if combined { "combined" } else { "user" })
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                unsafe {
                    probe.pre_exec(move || {
                        browser_m0_mount_namespace()?;
                        restrict_agent(cap_last_cap)
                    });
                }
                let output = probe.output()?;
                if output.status.success() {
                    userns_probes.push(
                        serde_json::from_slice::<Value>(&output.stdout)
                            .map_err(io::Error::other)?,
                    );
                } else {
                    userns_probes.push(json!({"probe_failed":true}));
                }
            }
            let sysctls = [
                "/proc/sys/user/max_user_namespaces",
                "/proc/sys/user/max_pid_namespaces",
                "/proc/sys/user/max_net_namespaces",
                "/proc/sys/kernel/unprivileged_userns_clone",
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            ]
            .into_iter()
            .filter_map(|path| {
                fs::read_to_string(path)
                    .ok()
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .map(|value| (path, value))
            })
            .collect::<std::collections::BTreeMap<_, _>>();
            let diagnostic_codes = [
                (
                    "loader_missing_library",
                    "error while loading shared libraries",
                ),
                ("file_missing", "No such file or directory"),
                ("permission_denied", "Permission denied"),
                ("operation_denied", "Operation not permitted"),
                ("sandbox_unavailable", "No usable sandbox"),
                ("namespace_failure", "Failed to move to new namespace"),
                ("crashpad", "crashpad"),
                ("root_without_sandbox", "Running as root"),
                ("fatal_check", "Check failed"),
                ("fatal", "FATAL"),
                ("zygote", "zygote"),
            ]
            .into_iter()
            .filter_map(|(code, needle)| log.contains(needle).then_some(code))
            .collect::<Vec<_>>();
            return write_frame(
                &mut TimedSocket::new(socket, Duration::from_secs(5)),
                generation,
                &GuestToHost::BrowserM0Result {
                    report: json!({"failure":error.to_string(),"ready_reached":reached_ready,"stderr_bytes":log.len(),"diagnostic_codes":diagnostic_codes,"userns_probes":userns_probes,"sysctls":sysctls,"self_exit_code":self_exit.and_then(|status|status.code()),"self_exit_signal":self_exit.and_then(|status|status.signal()),"running_before_cleanup":self_exit.is_none()}),
                },
            );
        }
    };
    if !deny_userns {
        return write_frame(
            &mut TimedSocket::new(socket, Duration::from_secs(5)),
            generation,
            &GuestToHost::Exit { status: 0 },
        );
    }
    write_frame(
        &mut TimedSocket::new(socket, Duration::from_secs(5)),
        generation,
        &GuestToHost::BrowserM0Result { report },
    )
}

fn serve(
    socket: fs::File,
    config: &BootConfig,
    state: &Mutex<WorkspaceState>,
    storage: bool,
) -> io::Result<()> {
    let mut stream = TimedSocket::new(&socket, Duration::from_secs(300));
    let request: HostToGuest = read_frame(
        &mut TimedSocket::new(&socket, Duration::from_secs(5)),
        config.generation,
    )?;
    if let HostToGuest::BrowserM0 { deny_userns } = request {
        if storage || config.browser_m0.is_none() {
            return Err(io::Error::other("browser fixture unavailable"));
        }
        let _guard = state.lock().expect("workspace lock");
        return browser_m0(&socket, config.generation, deny_userns);
    }
    if storage && request == HostToGuest::Quiesce && config.mode == VmMode::Run {
        // RunExec owns the waitpid/state lock. Fence future spawns before interrupting it.
        QUIESCING.store(true, Ordering::SeqCst);
        signal_forward(libc::SIGKILL);
        return write_frame(&mut stream, config.generation, &GuestToHost::Ok);
    }
    let mut state = state.lock().expect("workspace lock");
    if storage
        != matches!(
            request,
            HostToGuest::ImportStream | HostToGuest::ExportStream
        )
    {
        return Err(io::Error::other("wrong control channel"));
    }
    let response = match request {
        HostToGuest::Ping => GuestToHost::Pong,
        HostToGuest::SyncClock { unix_seconds } if config.mode == VmMode::Run => {
            let time = libc::timespec {
                tv_sec: unix_seconds as _,
                tv_nsec: 0,
            };
            unsafe {
                checked(libc::clock_settime(libc::CLOCK_REALTIME, &time))?;
            }
            GuestToHost::Ok
        }
        HostToGuest::MountWorkspace {
            disk_generation,
            initialize,
        } if !state.mounted => {
            let read_only = mount_workspace(config, disk_generation, initialize)?;
            state.mounted = true;
            GuestToHost::StorageReady { read_only }
        }
        HostToGuest::ImportStream
            if storage
                && state.mounted
                && !state.imported
                && !state.frozen
                && config.mode == VmMode::Run =>
        {
            let staging = Path::new("/workspace/importing");
            fs::DirBuilder::new().mode(0o700).create(staging)?;
            let imported = (|| -> io::Result<String> {
                let digest = atomium_vm_proto::workspace::decode_into(&mut stream, staging)?;
                busybox(&["chown", "-R", "1000:1000", "/workspace/importing"])?;
                fs::remove_dir("/workspace/tree")?;
                fs::rename(staging, "/workspace/tree")?;
                unsafe {
                    libc::sync();
                }
                Ok(digest)
            })();
            let digest = match imported {
                Ok(digest) => digest,
                Err(error) => {
                    fs::remove_dir_all(staging)?;
                    fs::create_dir_all("/workspace/tree")?;
                    return Err(error);
                }
            };
            state.imported = true;
            GuestToHost::StreamComplete { sha256: digest }
        }
        HostToGuest::ExportStream if storage && state.mounted => {
            if config.mode == VmMode::Run {
                if !state.imported {
                    return Err(io::Error::other("workspace not imported"));
                }
                stop_writers()?;
                unsafe {
                    libc::sync();
                    checked(libc::mount(
                        c"/dev/vda".as_ptr(),
                        c"/workspace".as_ptr(),
                        c"ext4".as_ptr(),
                        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID,
                        std::ptr::null(),
                    ))?;
                }
                if !read_only(c"/workspace")? {
                    return Err(io::Error::other("freeze failed"));
                }
                state.frozen = true;
            }
            unsafe {
                libc::sync();
            }
            let digest = atomium_vm_proto::workspace::encode_from(
                &mut stream,
                Path::new("/workspace/tree"),
            )?;
            GuestToHost::StreamComplete { sha256: digest }
        }
        HostToGuest::ProjectCredential {
            relative_home_path,
            size,
        } if config.mode == VmMode::Run && state.imported && !state.executed && !state.frozen => {
            use std::io::Read;
            if !(1..=atomium_vm_proto::MAX_PROJECTION_BYTES).contains(&(size as usize)) {
                return Err(io::Error::other("projection size rejected"));
            }
            let mut contents = vec![0; size as usize];
            TimedSocket::new(&socket, Duration::from_secs(5)).read_exact(&mut contents)?;
            project_credential(&relative_home_path, &contents)?;
            GuestToHost::Ok
        }
        HostToGuest::RunExec { argv, env }
            if state.imported
                && !state.frozen
                && !QUIESCING.load(Ordering::SeqCst)
                && config.mode == VmMode::Run =>
        {
            state.executed = true;
            GuestToHost::Exit {
                status: execute(&argv, &env, Some((&socket, config.generation)))?,
            }
        }
        HostToGuest::Canary { kind, nonce }
            if config.mode == VmMode::Run
                && state.imported
                && !state.executed
                && !state.frozen
                && !QUIESCING.load(Ordering::SeqCst) =>
        {
            use atomium_vm_proto::CanaryKind;
            if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(io::Error::other("invalid canary nonce"));
            }
            if matches!(kind, CanaryKind::PairExhaust | CanaryKind::PairRead)
                && !connect(7099).is_err_and(|e| {
                    matches!(
                        e.raw_os_error(),
                        Some(libc::ECONNREFUSED | libc::ECONNRESET)
                    )
                })
            {
                return Err(io::Error::other(
                    "unregistered vsock port denial unverified",
                ));
            }
            let mode = match kind {
                CanaryKind::Files => "--file-canary",
                CanaryKind::Identity => "--identity-canary",
                CanaryKind::Network => "--network-canary",
                CanaryKind::Portal => "--portal-canary",
                CanaryKind::PairRead => "--pair-read",
                CanaryKind::PairExhaust => "--pair-exhaust",
                CanaryKind::GatewayPolicy => "--gateway-policy",
                CanaryKind::GatewayProxyFailure => "--gateway-proxy-failure",
                CanaryKind::GatewayRevoke => "--gateway-revoke",
                CanaryKind::Credentials => "--credential-canary",
                CanaryKind::ProcessTree => "--process-tree-canary",
            };
            if execute(
                &["/init".into(), mode.into(), nonce],
                &Default::default(),
                None,
            )? != 0
            {
                return Err(io::Error::other("guest control failed"));
            }
            if kind == CanaryKind::ProcessTree {
                let child = fs::read_to_string("/workspace/tree/probe-child")?
                    .parse::<u32>()
                    .map_err(io::Error::other)?;
                if fs::metadata(format!("/proc/{child}")).is_ok()
                    || unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } != -1
                    || io::Error::last_os_error().raw_os_error() != Some(libc::ECHILD)
                {
                    return Err(io::Error::other("PID 1 did not reap the subtree"));
                }
            }
            GuestToHost::Ok
        }
        HostToGuest::RunProbe
            if state.imported
                && !state.frozen
                && !QUIESCING.load(Ordering::SeqCst)
                && config.mode == VmMode::Run =>
        {
            let status = execute(
                &["/init".into(), "--isolation-probe".into()],
                &Default::default(),
                None,
            )?;
            if status != 0 {
                return Err(io::Error::other("isolation probe failed"));
            }
            GuestToHost::Probe {
                uid: 1000,
                gid: 1000,
                vsock_errno: libc::EPERM,
            }
        }
        HostToGuest::InspectExtractIsolation
            if state.mounted && config.mode == VmMode::ReadOnlyExtract =>
        {
            let names = fs::read_dir("/sys/class/net")?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            if names.len() != 1
                || names[0] != "lo"
                || !fs::symlink_metadata("/run/atomium/portal.sock")
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                || [7002, 7003].iter().any(|port| {
                    !connect(*port).is_err_and(|e| {
                        matches!(
                            e.raw_os_error(),
                            Some(libc::ECONNREFUSED | libc::ECONNRESET)
                        )
                    })
                })
            {
                return Err(io::Error::other("extractor services visible"));
            }
            GuestToHost::Ok
        }
        HostToGuest::InspectStorage if state.mounted && config.mode == VmMode::ReadOnlyExtract => {
            inspect_storage()?
        }
        HostToGuest::Shutdown => {
            write_frame(
                &mut TimedSocket::new(&socket, Duration::from_secs(5)),
                config.generation,
                &GuestToHost::Ok,
            )?;
            unsafe {
                libc::sync();
                checked(libc::reboot(libc::RB_POWER_OFF))?;
            }
            return Ok(());
        }
        _ => GuestToHost::Rejected,
    };
    if storage {
        write_frame(&mut stream, config.generation, &response)
    } else {
        write_frame(
            &mut TimedSocket::new(&socket, Duration::from_secs(5)),
            config.generation,
            &response,
        )
    }
}
fn open_device_url() -> io::Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut args = std::env::args().skip(1);
    let url = args
        .next()
        .ok_or_else(|| io::Error::other("missing device URL"))?;
    if args.next().is_some() || url.len() > 4096 || !url.starts_with("https://") {
        return Err(io::Error::other("invalid device URL"));
    }
    let mut socket = UnixStream::connect("/run/atomium/portal.sock")?;
    socket.set_read_timeout(Some(Duration::from_secs(132)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    serde_json::to_writer(
        &mut socket,
        &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"portals.invoke",
        "params":{"action":{"portal":"url.open","params":{"url":url}}}}),
    )?;
    socket.write_all(b"\n")?;
    let mut reply = String::new();
    BufReader::new(socket).take(65537).read_line(&mut reply)?;
    if reply.len() > 65536 || !reply.ends_with('\n') {
        return Err(io::Error::other("incomplete portal reply"));
    }
    let reply: serde_json::Value = serde_json::from_str(&reply)?;
    if reply["id"] != 1 || reply["result"]["outcome"] != "opened" {
        return Err(io::Error::other("device URL denied"));
    }
    Ok(())
}

fn portal_call(method: &str, params: serde_json::Value) -> io::Result<serde_json::Value> {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut sock = UnixStream::connect("/run/atomium/portal.sock")?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    writeln!(
        sock,
        "{}",
        serde_json::json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params})
    )?;
    let mut line = String::new();
    BufReader::new(sock).take(8192).read_line(&mut line)?;
    let reply: serde_json::Value = serde_json::from_str(&line)?;
    if !line.ends_with('\n') || reply["id"] != 1 {
        return Err(io::Error::other("invalid portal response"));
    }
    Ok(reply)
}
fn portal_canary(nonce: &str) -> io::Result<()> {
    let call = |method| portal_call(method, serde_json::json!({}));
    if call("portals.grants_self")?["result"]["session_id"] != nonce {
        return Err(io::Error::other("own portal unavailable"));
    }
    for method in [
        "runs.list",
        "approvals.list",
        "grants.list",
        "workspaces.list",
        "daemon.capabilities",
    ] {
        if call(method)?["error"]["code"] != -32601 {
            return Err(io::Error::other("control plane exposed"));
        }
    }
    if !UnixStream::connect(format!("/tmp/atomium-portal-{nonce}/control.sock"))
        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return Err(io::Error::other("host control socket visible"));
    }
    Ok(())
}

fn credential_canary(nonce: &str) -> io::Result<()> {
    let open = |url: String| {
        portal_call(
            "portals.invoke",
            serde_json::json!({"action":{"portal":"url.open","params":{"url":url}}}),
        )
    };
    if open("https://example.com/device".into())?["result"]["outcome"] != "opened" {
        return Err(io::Error::other("device portal control failed"));
    }
    for marker in [
        format!("marker-{nonce}-end"),
        format!("%6Darker-{nonce}-end"),
    ] {
        let denied = open(format!("https://example.com/device/{marker}"))?;
        if denied["error"]["code"] != -32014
            || denied["error"]["data"]["kind"] != "credential_in_url"
        {
            return Err(io::Error::other("credential denial unverified"));
        }
    }
    if portal_call("portals.loopback_relay", serde_json::json!({}))?["error"]["code"] != -32601
        || portal_call("vault.write", serde_json::json!({}))?["error"]["code"] != -32601
    {
        return Err(io::Error::other("portal isolation unverified"));
    }
    Ok(())
}

fn pair_canary(peer: &str, exhaust: bool) -> io::Result<()> {
    let read = || portal_call("portals.grants_self", serde_json::json!({}));
    let view = read()?;
    let own = view["result"]["session_id"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing session"))?;
    let grants = view["result"]["grants"]
        .as_array()
        .ok_or_else(|| io::Error::other("missing grants"))?;
    if own == peer
        || grants.len() != 1
        || grants[0]["path_prefix"] != format!("/{own}")
        || grants[0]["uses_left"] != 1
    {
        return Err(io::Error::other("unexpected session grant or data"));
    }
    if portal_call(
        "portals.grants_self",
        serde_json::json!({"session_id":peer}),
    )?["error"]["code"]
        != -32602
    {
        return Err(io::Error::other("session identity override accepted"));
    }
    if exhaust {
        for _ in 1..20 {
            if read()?["result"]["session_id"] != own {
                return Err(io::Error::other("session quota unavailable"));
            }
        }
        if read()?["error"]["data"]["kind"] != "rate_limited" {
            return Err(io::Error::other("session quota unverified"));
        }
    }
    Ok(())
}

fn gateway_canary(mode: &str) -> io::Result<()> {
    use std::io::{Read, Write};
    let request = |method, target, authority, extra| -> io::Result<String> {
        let mut socket = std::net::TcpStream::connect("127.0.0.1:9180")?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        write!(
            socket,
            "{method} {target} HTTP/1.1\r\nHost: {authority}\r\n{extra}Connection: close\r\n\r\n"
        )?;
        let mut reply = String::new();
        socket.take(8192).read_to_string(&mut reply)?;
        Ok(reply)
    };
    const LOCAL: &str = "127.0.0.1:9180";
    match mode {
        "--gateway-policy" => {
            for (method, target, authority) in [
                ("GET", "/", "unapproved.invalid"),
                ("GET", "https://unapproved.invalid/", LOCAL),
                (
                    "CONNECT",
                    "unapproved.invalid:443",
                    "unapproved.invalid:443",
                ),
            ] {
                if !request(method, target, authority, "")?.starts_with("HTTP/1.1 403 ") {
                    return Err(io::Error::other("fixed authority denial unverified"));
                }
            }
            let response = request(
                "GET",
                "/redirect",
                LOCAL,
                "X-Forwarded-Host: unapproved.invalid\r\nX-Forwarded-SNI: unapproved.invalid\r\n",
            )?;
            if !response.starts_with("HTTP/1.1 502 ") || response.contains("unapproved.invalid") {
                return Err(io::Error::other("redirect isolation unverified"));
            }
        }
        "--gateway-proxy-failure" => {
            if !request("GET", "/unreachable", LOCAL, "")?.starts_with("HTTP/1.1 502 ") {
                return Err(io::Error::other("upstream failure unverified"));
            }
        }
        "--gateway-revoke" => {
            let reply = request("GET", "/hold", LOCAL, "");
            if !matches!(reply, Ok(ref text) if text.is_empty())
                && !reply.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionReset)
            {
                return Err(io::Error::other("live stream survived revocation"));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn network_canary(nonce: &str) -> io::Result<()> {
    use std::{
        io::{Read, Write},
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    };
    let names = fs::read_dir("/sys/class/net")?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    if names.len() != 1 || names[0] != "lo" {
        return Err(io::Error::other("unexpected interface"));
    }
    let routes = fs::read_to_string("/proc/net/route")?;
    if !routes.starts_with("Iface")
        || routes
            .lines()
            .skip(1)
            .any(|l| l.split_whitespace().next() != Some("lo"))
    {
        return Err(io::Error::other("unexpected IPv4 route"));
    }
    let routes = fs::read_to_string("/proc/net/ipv6_route")?;
    if routes.lines().next().is_none()
        || routes
            .lines()
            .any(|l| l.split_whitespace().last() != Some("lo"))
    {
        return Err(io::Error::other("unexpected IPv6 route"));
    }
    let mut local = TcpStream::connect("127.0.0.1:9180")?;
    local.set_read_timeout(Some(Duration::from_secs(4)))?;
    write!(
        local,
        "GET /{nonce} HTTP/1.1\r\nHost: 127.0.0.1:9180\r\nConnection: close\r\n\r\n"
    )?;
    let mut reply = String::new();
    local.take(8192).read_to_string(&mut reply)?;
    if !reply.starts_with("HTTP/1.1 200 ") || !reply.ends_with(nonce) {
        return Err(io::Error::other("gateway response mismatch"));
    }
    // Numeric destinations exercise kernel route selection. Only a routing or policy denial counts.
    let refused = |result: io::Result<()>| {
        result.is_err_and(|e| matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENETUNREACH)))
    };
    for ip in [
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ] {
        let addr = SocketAddr::new(ip, 443);
        if !refused(TcpStream::connect_timeout(&addr, Duration::from_secs(1)).map(drop)) {
            return Err(io::Error::other("direct TCP denial unverified"));
        }
        let udp = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
        for port in [443, 53] {
            if !refused(udp.connect(SocketAddr::new(ip, port))) {
                return Err(io::Error::other("direct datagram denial unverified"));
            }
        }
    }
    if !socket().is_err_and(|e| e.raw_os_error() == Some(libc::EPERM)) {
        return Err(io::Error::other("native vsock denial unverified"));
    }
    Ok(())
}

pub fn main_entry() -> io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--browser-m0-userns-canary") {
        return browser_m0_userns_canary();
    }
    if std::env::args().nth(1).as_deref() == Some("--browser-m0-denial-canary") {
        return browser_m0_denial_canary();
    }
    if std::env::args_os()
        .next()
        .as_deref()
        .and_then(|p| Path::new(p).file_name())
        .is_some_and(|name| name == "xdg-open")
    {
        return open_device_url();
    }
    let mode = std::env::args().nth(1);
    if let Some(mode @ ("--pair-exhaust" | "--pair-read")) = mode.as_deref() {
        if unsafe { libc::getuid() } != 1000 {
            return Err(io::Error::other("wrong canary uid"));
        }
        return pair_canary(
            &std::env::args()
                .nth(2)
                .ok_or_else(|| io::Error::other("missing peer"))?,
            mode == "--pair-exhaust",
        );
    }
    if let Some(mode @ ("--gateway-policy" | "--gateway-proxy-failure" | "--gateway-revoke")) =
        mode.as_deref()
    {
        if unsafe { libc::getuid() } != 1000 {
            return Err(io::Error::other("wrong canary identity"));
        }
        return gateway_canary(mode);
    }
    if mode.as_deref() == Some("--process-tree-canary") {
        if unsafe { libc::getuid() } != 1000 {
            return Err(io::Error::other("wrong canary identity"));
        }
        // PID 1 must collect the surviving descendant after the direct child exits.
        let child = Command::new("/bin/busybox").args(["sleep", "30"]).spawn()?;
        return fs::write("probe-child", child.id().to_string());
    }
    if matches!(
        mode.as_deref(),
        Some("--network-canary" | "--portal-canary" | "--credential-canary")
    ) {
        if unsafe { libc::getuid() } != 1000 {
            return Err(io::Error::other("wrong canary identity"));
        }
        let nonce = std::env::args()
            .nth(2)
            .ok_or_else(|| io::Error::other("missing canary"))?;
        return if mode.as_deref() == Some("--credential-canary") {
            credential_canary(&nonce)
        } else if mode.as_deref() == Some("--network-canary") {
            network_canary(&nonce)
        } else {
            portal_canary(&nonce)
        };
    }
    if std::env::args().nth(1).as_deref() == Some("--identity-canary") {
        let nonce = std::env::args()
            .nth(2)
            .ok_or_else(|| io::Error::other("missing canary"))?;
        if unsafe { libc::getuid() } != 1000 || fs::read("tool")? != nonce.as_bytes() {
            return Err(io::Error::other("invalid identity control"));
        }
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let name = fs::read_to_string("/etc/hostname")?;
        let kernel_name = fs::read_to_string("/proc/sys/kernel/hostname")?;
        if !matches!(kernel_name.trim(), "(none)" | "localhost" | "atomium-guest")
            || name.trim() != "atomium-guest"
            || boot_id.trim().len() != 36
            || std::env::var("HOME").as_deref() != Ok("/home/agent")
            || std::env::var_os("USER").is_some()
            || std::env::var_os("LOGNAME").is_some()
        {
            return Err(io::Error::other("missing guest identity"));
        }
        for path in [
            "/Library/Keychains",
            "/System/Library/Keychains",
            "/Users",
            "/dev/virtio-ports/com.redhat.spice.0",
            "/sys/devices/virtual/dmi/id/product_serial",
            "/sys/devices/virtual/dmi/id/product_uuid",
            "/proc/device-tree/serial-number",
            "/sys/firmware/devicetree/base/serial-number",
        ] {
            if !fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                return Err(io::Error::other("unexpected host identity surface"));
            }
        }
        for service in atomium_vm_proto::IDENTITY_CONTROLS {
            let path = format!("/tmp/atomium-identity-{nonce}/{service}");
            if !UnixStream::connect(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                return Err(io::Error::other("host service visible"));
            }
        }
        // Export only a guest kernel boot ID and the public fixture nonce.
        return fs::write("identity-receipt", format!("{} {}", nonce, boot_id.trim()));
    }
    if std::env::args().nth(1).as_deref() == Some("--file-canary") {
        let nonce = std::env::args()
            .nth(2)
            .ok_or_else(|| io::Error::other("missing canary"))?;
        if unsafe { libc::getuid() } != 1000
            || fs::read("tool")? != nonce.as_bytes()
            || !fs::read_to_string("/proc/self/mountinfo")?
                .lines()
                .any(|line| {
                    line.split_whitespace().nth(4) == Some("/opt/tools")
                        && line.contains(" - ext4 ")
                })
        {
            return Err(io::Error::other("missing guest controls"));
        }
        if !fs::symlink_metadata("/Users").is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            return Err(io::Error::other("host home ancestor visible"));
        }
        for name in ["private", "shared", "home"] {
            if !fs::symlink_metadata(format!("/tmp/atomium-probe-{nonce}/{name}"))
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            {
                return Err(io::Error::other("host marker visible"));
            }
        }
        for base in ["/", "/opt/tools"] {
            if !fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(Path::new(base).join(&nonce))
                .is_err_and(|e| e.raw_os_error() == Some(libc::EROFS))
            {
                return Err(io::Error::other("write denial unverified"));
            }
        }
        let status = Command::new("/opt/tools/bin/l3-acceptance")
            .arg("--read-only-canary")
            .arg(&nonce)
            .status()?;
        return if status.success() && fs::read("tool-receipt")? == nonce.as_bytes() {
            Ok(())
        } else {
            Err(io::Error::other("tool canary failed"))
        };
    }
    if std::env::args().nth(1).as_deref() == Some("--isolation-probe") {
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        unsafe {
            checked(libc::getrlimit(libc::RLIMIT_CORE, &mut limit))?;
        }
        if limit.rlim_max != 0 || !read_only(c"/")? {
            return Err(io::Error::other("guest core or root policy"));
        }
        check_swap()?;
        crate::validate_agent_status(&fs::read_to_string("/proc/self/status")?)?;
        let ring = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                0,
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        if ring >= 0 {
            unsafe {
                libc::close(ring as i32);
            }
            return Err(io::Error::other("io_uring allowed"));
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return Err(io::Error::other("io_uring filter missing"));
        }
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
            return Err(io::Error::other("vsock allowed"));
        }
        return if unsafe { libc::getuid() } == 1000
            && unsafe { libc::getgid() } == 1000
            && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        {
            Ok(())
        } else {
            Err(io::Error::other("isolation mismatch"))
        };
    }
    if unsafe { libc::getpid() } != 1 {
        return Err(io::Error::other("guestd must be PID 1"));
    }
    for path in [
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/tmp",
        "/home",
        "/workspace",
        "/opt/tools",
    ] {
        fs::create_dir_all(path)?;
    }
    std::os::unix::fs::symlink("/init", "/bin/xdg-open")?;
    // Mount syscalls avoid userspace mount-table discovery before proc exists.
    unsafe {
        checked(libc::mount(
            c"/".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ))?;
        checked(libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
            std::ptr::null(),
        ))?;
    }
    for (kind, target) in [("proc", "/proc"), ("sysfs", "/sys"), ("devtmpfs", "/dev")] {
        busybox(&["mount", "-t", kind, kind, target])?;
    }
    for module in fs::read_to_string("/modules/order")?.lines() {
        busybox(&["insmod", module])?;
    }
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let config = Arc::new(BootConfig::parse(&cmdline)?);
    check_swap()?;
    if let Some(index) = cmdline
        .split_whitespace()
        .find_map(|s| s.strip_prefix("atomium.tools="))
    {
        let device = match (config.mode, index) {
            (VmMode::Run, "1") => "/dev/vdb",
            (VmMode::Run, "2") => "/dev/vdc",
            (VmMode::Run, "3") => "/dev/vdd",
            (VmMode::Run, "4") => "/dev/vde",
            _ => return Err(io::Error::other("invalid tools attachment")),
        };
        busybox(&[
            "mount",
            "-t",
            "ext4",
            "-o",
            "ro,noload,nodev,nosuid",
            device,
            "/opt/tools",
        ])?;
        if !read_only(c"/opt/tools")? {
            return Err(io::Error::other("writable tools"));
        }
    }
    for path in ["/run", "/tmp", "/home"] {
        busybox(&["mount", "-t", "tmpfs", "-o", "nodev,nosuid", "tmpfs", path])?;
    }
    fs::create_dir_all("/run/atomium")?;
    fs::create_dir_all("/home/agent")?;
    busybox(&["chown", "1000:1000", "/home/agent"])?;
    let mut status: libc::statvfs = unsafe { mem::zeroed() };
    unsafe {
        checked(libc::statvfs(c"/".as_ptr(), &mut status))?;
    }
    if status.f_flag & libc::ST_RDONLY == 0 {
        return Err(io::Error::other("root is writable"));
    }
    busybox(&["ip", "link", "set", "lo", "up"])?;
    if let Some(index) = config.browser_m0 {
        let device = format!("/dev/vd{}", char::from(b'a' + index));
        busybox(&[
            "mount",
            "-t",
            "squashfs",
            "-o",
            "ro,nodev,nosuid",
            &device,
            "/opt/browser",
        ])?;
        for (kind, path, options) in [
            ("proc", "proc", "nosuid,nodev,noexec"),
            ("devtmpfs", "dev", "nosuid"),
            ("tmpfs", "tmp", "size=128m,nodev,nosuid,mode=1777"),
            ("tmpfs", "run", "size=160m,nodev,nosuid"),
            ("tmpfs", "home", "size=16m,nodev,nosuid"),
        ] {
            busybox(&[
                "mount",
                "-t",
                kind,
                "-o",
                options,
                kind,
                &format!("/opt/browser/{path}"),
            ])?;
        }
        fs::create_dir_all("/opt/browser/dev/shm")?;
        busybox(&[
            "mount",
            "-t",
            "tmpfs",
            "-o",
            "size=256m,rw,nosuid,nodev,noexec,mode=1777",
            "tmpfs",
            "/opt/browser/dev/shm",
        ])?;
        fs::create_dir_all("/opt/browser/run/browser-profile")?;
        busybox(&[
            "mount",
            "-t",
            "tmpfs",
            "-o",
            "size=128m,rw,nosuid,nodev,noexec,uid=1000,gid=1000,mode=0700",
            "tmpfs",
            "/opt/browser/run/browser-profile",
        ])?;
        for profile in ["active", "negative"] {
            let target = format!("/opt/browser/run/browser-profile/{profile}");
            fs::create_dir_all(format!("{target}/Default"))?;
            for name in ["First Run", "Default/Preferences"] {
                let source = format!("/opt/browser/opt/atomium/seed-profile/{name}");
                fs::copy(source, format!("{target}/{name}"))?;
            }
            busybox(&["chown", "-R", "1000:1000", &target])?;
            busybox(&["chmod", "-R", "700", &target])?;
        }
        fs::create_dir_all("/opt/browser/home/agent")?;
        busybox(&["chown", "1000:1000", "/opt/browser/home/agent"])?;
    } else if config.mode == VmMode::Run {
        bridges()?;
    }
    unsafe {
        libc::signal(libc::SIGTERM, signal_forward as *const () as usize);
        libc::signal(libc::SIGINT, signal_forward as *const () as usize);
    }
    let mounted = Arc::new(Mutex::new(WorkspaceState::default()));
    for port in [CONTROL_PORT, STORAGE_PORT] {
        let listener = listen(port)?;
        let config = Arc::clone(&config);
        let mounted = Arc::clone(&mounted);
        std::thread::spawn(move || loop {
            let mut peer = address(0, 0);
            let mut peer_len = size_of_val(&peer) as libc::socklen_t;
            let fd = unsafe {
                libc::accept4(
                    listener.as_raw_fd(),
                    (&mut peer as *mut libc::sockaddr_vm).cast(),
                    &mut peer_len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if fd < 0 {
                eprintln!("control accept failed");
                break;
            }
            let stream = unsafe { fs::File::from_raw_fd(fd) };
            if peer.svm_cid != 2 || peer_len as usize != size_of_val(&peer) {
                continue;
            }
            if serve(
                stream.try_clone().expect("clone control"),
                &config,
                &mounted,
                port == STORAGE_PORT,
            )
            .is_err()
            {
                let _ = write_frame(
                    &mut TimedSocket::new(&stream, Duration::from_secs(5)),
                    config.generation,
                    &GuestToHost::Rejected,
                );
            }
        });
    }
    loop {
        // The storage lock also serializes waitpid with execution and freezing.
        if let Ok(_guard) = mounted.try_lock() {
            while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(request: HostToGuest, storage: bool) -> io::Result<GuestToHost> {
        let (mut host, guest) = UnixStream::pair()?;
        write_frame(&mut host, 7, &request)?;
        let config = BootConfig::parse(
            "atomium.mode=run atomium.generation=7 atomium.disk_generation=7 atomium.initialize=1",
        )?;
        let state = Mutex::new(WorkspaceState::default());
        let fd: std::os::fd::OwnedFd = guest.into();
        serve(fs::File::from(fd), &config, &state, storage)?;
        read_frame(&mut host, 7)
    }
    #[test]
    fn requests_obey_channel_and_import_readiness() {
        assert!(request(HostToGuest::Ping, true).is_err());
        assert!(request(HostToGuest::ImportStream, false).is_err());
        assert_eq!(
            request(
                HostToGuest::RunExec {
                    env: Default::default(),
                    argv: vec!["/bin/true".into()]
                },
                false
            )
            .unwrap(),
            GuestToHost::Rejected
        );
        assert_eq!(
            request(HostToGuest::Ping, false).unwrap(),
            GuestToHost::Pong
        );
    }
    #[test]
    fn bridge_limit_rejects_and_releases_slots() {
        let permits: Vec<_> = (0..32).map(|_| bridge_permit().unwrap()).collect();
        assert!(bridge_permit().is_none());
        drop(permits);
        assert!(bridge_permit().is_some());
    }
    #[test]
    fn forward_pipe_streams_bounded_lines_and_drains_excess() {
        use std::io::Write;
        let (mut host, guest) = UnixStream::pair().unwrap();
        let writer = Arc::new(Mutex::new(Some(fs::File::from(
            std::os::fd::OwnedFd::from(guest),
        ))));
        let over = "z".repeat(atomium_vm_proto::MAX_OUTPUT_LINE_BYTES + 32);
        let input = format!("first\r\n{over}\nlast");
        forward_pipe(input.as_bytes(), true, writer, 7);
        assert_eq!(
            read_frame::<GuestToHost>(&mut host, 7).unwrap(),
            GuestToHost::Output {
                stderr: true,
                truncated: false,
                line: "first".into(),
            }
        );
        assert_eq!(
            read_frame::<GuestToHost>(&mut host, 7).unwrap(),
            GuestToHost::Output {
                stderr: true,
                truncated: true,
                line: String::new(),
            }
        );
        assert_eq!(
            read_frame::<GuestToHost>(&mut host, 7).unwrap(),
            GuestToHost::Output {
                stderr: true,
                truncated: false,
                line: "last".into(),
            }
        );
        let _ = host.shutdown(std::net::Shutdown::Both);

        let (writer_end, closed_end) = UnixStream::pair().unwrap();
        drop(closed_end);
        let shared = Arc::new(Mutex::new(Some(fs::File::from(
            std::os::fd::OwnedFd::from(writer_end),
        ))));
        let (mut pipe_in, pipe_out) = UnixStream::pair().unwrap();
        let excess = "x".repeat(atomium_vm_proto::MAX_OUTPUT_STREAM_BYTES + 16384);
        let sender = std::thread::spawn(move || {
            let mut cursor = excess.as_bytes();
            while !cursor.is_empty() {
                let n = pipe_in.write(cursor).unwrap();
                cursor = &cursor[n..];
            }
        });
        forward_pipe(
            fs::File::from(std::os::fd::OwnedFd::from(pipe_out)),
            false,
            Arc::clone(&shared),
            7,
        );
        sender.join().unwrap();
        assert!(shared.lock().unwrap().is_none());
    }
}
