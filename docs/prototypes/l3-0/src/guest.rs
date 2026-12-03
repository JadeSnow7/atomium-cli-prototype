use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    mem,
    net::{Shutdown, TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{symlink, FileTypeExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::Command,
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::{Duration, Instant},
};

type R<T> = io::Result<T>;
fn err(s: &str) -> io::Error {
    io::Error::other(s)
}
fn ok(n: i32) -> R<i32> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}
fn bb(args: &[&str]) -> R<()> {
    let r = Command::new("/bin/busybox").args(args).status()?;
    if r.success() {
        Ok(())
    } else {
        Err(err(&format!("busybox {} exit {r}", args[0])))
    }
}
fn vsocket() -> R<fs::File> {
    Ok(unsafe {
        fs::File::from_raw_fd(ok(libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
        ))?)
    })
}
fn addr(cid: u32, port: u32) -> libc::sockaddr_vm {
    let mut a: libc::sockaddr_vm = unsafe { mem::zeroed() };
    a.svm_family = libc::AF_VSOCK as _;
    a.svm_cid = cid;
    a.svm_port = port;
    a
}
fn vsconnect(port: u32) -> R<fs::File> {
    let f = vsocket()?;
    let a = addr(2, port);
    let t = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    unsafe {
        ok(libc::setsockopt(
            f.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&t as *const libc::timeval).cast(),
            size_of_val(&t) as _,
        ))?;
        ok(libc::connect(
            f.as_raw_fd(),
            (&a as *const libc::sockaddr_vm).cast(),
            size_of_val(&a) as _,
        ))?;
    }
    Ok(f)
}
fn listener() -> R<fs::File> {
    let f = vsocket()?;
    let a = addr(u32::MAX, 7001);
    unsafe {
        ok(libc::bind(
            f.as_raw_fd(),
            (&a as *const libc::sockaddr_vm).cast(),
            size_of_val(&a) as _,
        ))?;
        ok(libc::listen(f.as_raw_fd(), 32))?;
    }
    Ok(f)
}
fn bridge(local: &str, tag: u8) -> R<()> {
    let l = TcpListener::bind(local)?;
    thread::spawn(move || {
        for s in l.incoming() {
            thread::spawn(move || -> R<()> {
                let mut s = s?;
                let mut v = vsconnect(7002)?;
                v.write_all(&[tag])?;
                let mut tx = v.try_clone()?;
                let mut rx = s.try_clone()?;
                let upstream = thread::spawn(move || {
                    let r = io::copy(&mut rx, &mut tx);
                    unsafe { libc::shutdown(tx.as_raw_fd(), libc::SHUT_WR) };
                    r
                });
                let r = io::copy(&mut v, &mut s);
                s.shutdown(Shutdown::Write)?;
                r?;
                upstream.join().unwrap()?;
                Ok(())
            });
        }
    });
    Ok(())
}
fn seccomp() -> R<()> {
    let stmt = |code, k| libc::sock_filter {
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
        stmt(0x20, 4),
        jump(0xc00000b7, 1, 0),
        stmt(6, 0x80000000),
        stmt(0x20, 0),
        jump(libc::SYS_socket as _, 0, 3),
        stmt(0x20, 16),
        jump(libc::AF_VSOCK as _, 0, 1),
        stmt(6, 0x00050000 | libc::EPERM as u32),
        stmt(6, 0x7fff0000),
    ];
    let p = libc::sock_fprog {
        len: ops.len() as _,
        filter: ops.as_mut_ptr(),
    };
    unsafe {
        ok(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        ok(libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &p,
        ))?;
    }
    Ok(())
}
fn isolation() -> R<()> {
    seccomp()?;
    let status = fs::read_to_string("/proc/self/status")?;
    for l in status.lines().filter(|s| {
        [
            "Uid:",
            "Gid:",
            "Groups:",
            "CapEff:",
            "NoNewPrivs:",
            "Seccomp:",
        ]
        .iter()
        .any(|p| s.starts_with(p))
    }) {
        println!("{l}");
    }
    fs::write("/workspace/probe-rw", b"uid-1000")?;
    println!(
        "workspace_rw={}",
        fs::read("/workspace/probe-rw")? == b"uid-1000"
    );
    fs::remove_file("/workspace/probe-rw")?;
    println!(
        "external_errno={}",
        TcpStream::connect("192.0.2.1:80")
            .err()
            .and_then(|e| e.raw_os_error())
            .unwrap_or(0)
    );
    println!(
        "vsock_errno={}",
        vsocket().err().and_then(|e| e.raw_os_error()).unwrap_or(0)
    );
    Ok(())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn identity(out: &mut fs::File) -> R<()> {
    for p in [
        "/proc/cmdline",
        "/etc/hostname",
        "/proc/sys/kernel/hostname",
        "/etc/machine-id",
        "/etc/resolv.conf",
        "/proc/1/environ",
    ] {
        match fs::read(p) {
            Ok(b) => writeln!(out, "{p}\t{}", hex(&b))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => writeln!(out, "{p}\tABSENT")?,
            Err(e) => return Err(e),
        }
    }
    let mut interfaces = fs::read_dir("/sys/class/net")?
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    interfaces.sort();
    writeln!(out, "net\t{}", hex(interfaces.join(",").as_bytes()))?;
    let d = Path::new("/sys/class/dmi/id");
    writeln!(
        out,
        "dmi_present\t{}",
        hex(d.exists().to_string().as_bytes())
    )?;
    if d.exists() {
        for e in fs::read_dir(d)? {
            let p = e?.path();
            if p.is_file() {
                writeln!(
                    out,
                    "dmi/{}\t{}",
                    p.file_name().unwrap().to_string_lossy(),
                    hex(&fs::read(&p)?)
                )?;
            }
        }
    }
    for (k, v) in env::vars() {
        writeln!(out, "env/{k}\t{}", hex(v.as_bytes()))?;
    }
    Ok(())
}
fn export(dir: &Path, out: &mut fs::File) -> R<()> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let path = e.path();
        let ty = e.file_type()?;
        if ty.is_dir() {
            export(&path, out)?;
            continue;
        }
        let name = path
            .strip_prefix("/workspace")
            .unwrap()
            .as_os_str()
            .as_encoded_bytes();
        let (kind, body) = if ty.is_symlink() {
            (
                b'L',
                fs::read_link(&path)?
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            )
        } else if ty.is_file() {
            (b'F', fs::read(&path)?)
        } else {
            return Err(err("unexpected file type"));
        };
        out.write_all(&[kind])?;
        out.write_all(&(name.len() as u32).to_be_bytes())?;
        out.write_all(&(body.len() as u32).to_be_bytes())?;
        out.write_all(name)?;
        out.write_all(&body)?;
    }
    Ok(())
}
static EOF: AtomicI32 = AtomicI32::new(-999);
fn cmd(f: fs::File, mode: &str) -> R<()> {
    let mut input = BufReader::new(f.try_clone()?);
    let mut out = f;
    let mut msg = String::new();
    input.read_line(&mut msg)?;
    let words: Vec<_> = msg.split_whitespace().collect();
    match words.as_slice() {
        ["PING"] => out.write_all(b"PONG\n")?,
        ["STOP"] => {
            out.write_all(b"POWEROFF\n")?;
            unsafe {
                libc::sync();
                libc::reboot(libc::RB_POWER_OFF);
            }
        }
        ["BULK", n] => {
            let mut left: usize = n.parse().map_err(|_| err("size"))?;
            let mut buf = [0; 65536];
            while left > 0 {
                let chunk = left.min(buf.len());
                input.read_exact(&mut buf[..chunk])?;
                if buf[..chunk].iter().any(|&x| x != 90) {
                    return Err(err("bulk content"));
                }
                left -= chunk;
            }
            out.write_all(b"ACK\n")?;
            EOF.store(
                match input.read(&mut buf) {
                    Ok(n) => n as i32,
                    Err(e) => -e.raw_os_error().unwrap_or(1),
                },
                Ordering::SeqCst,
            );
        }
        ["EOF"] => writeln!(out, "{}", EOF.load(Ordering::SeqCst))?,
        ["IMPORT", n] if mode == "writer" => {
            let n: usize = n.parse().map_err(|_| err("size"))?;
            if n > 65536 {
                return Err(err("fixture cap"));
            }
            let mut data = vec![0; n];
            input.read_exact(&mut data)?;
            fs::write("/workspace/rescued.txt", data)?;
            fs::create_dir_all("/workspace/.GIT/hooks")?;
            fs::write("/workspace/.GIT/hooks/pre-commit", b"inert fixture\n")?;
            symlink("/etc/passwd", "/workspace/escape")?;
            unsafe { libc::sync() };
            out.write_all(b"SYNCED\n")?;
        }
        ["MOUNT"] => {
            for line in fs::read_to_string("/proc/mounts")?
                .lines()
                .filter(|l| l.split_whitespace().nth(1) == Some("/workspace"))
            {
                writeln!(out, "{line}")?;
            }
            out.write_all(&fs::read("/sys/class/block/vda/ro")?)?;
        }
        ["READONLY"] if mode == "rescue" => writeln!(
            out,
            "{}",
            fs::write("/workspace/write-probe", b"x")
                .err()
                .and_then(|e| e.raw_os_error())
                .unwrap_or(0)
        )?,
        ["EXPORT"] if mode == "rescue" => {
            export(Path::new("/workspace"), &mut out)?;
            out.write_all(b"E")?;
        }
        ["PROBES"] if mode == "writer" => {
            writeln!(out, "root_uid={}", unsafe { libc::geteuid() })?;
            writeln!(out, "root_vsock={}", vsocket().is_ok())?;
            writeln!(
                out,
                "unlisted_errno={}",
                vsconnect(17999)
                    .err()
                    .and_then(|e| e.raw_os_error())
                    .unwrap_or(0)
            )?;
            let p = Command::new("/init")
                .arg("probe")
                .gid(1000)
                .uid(1000)
                .output()?;
            out.write_all(&p.stdout)?;
            out.write_all(&p.stderr)?;
            writeln!(out, "probe_exit={}", p.status.code().unwrap_or(-1))?;
        }
        ["IDENTITY"] => identity(&mut out)?,
        ["PROXY"] | ["SSE"] if mode == "writer" => {
            let mut c = Command::new("/bin/curl");
            c.args([
                "--silent",
                "--show-error",
                "--fail",
                "--max-time",
                "12",
                "--no-buffer",
            ]);
            if words[0] == "PROXY" {
                c.args([
                    "--cacert",
                    "/etc/mock-ca.pem",
                    "https://allow.example.invalid/probe",
                ]);
            } else {
                c.args([
                    "--header",
                    "Authorization: Bearer guest-placeholder",
                    "http://127.0.0.1:9181/v1/events",
                ]);
            }
            let mut child = c
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            let mut stdout = child.stdout.take().unwrap();
            io::copy(&mut stdout, &mut out)?;
            let r = child.wait_with_output()?;
            out.write_all(&r.stderr)?;
            writeln!(out, "CURL_EXIT {}", r.status.code().unwrap_or(-1))?;
        }
        ["VERSION", name, device, n]
            if mode == "versions"
                && ["claude", "codex"].contains(name)
                && ["/dev/vda", "/dev/vdb"].contains(device) =>
        {
            let n: u64 = n.parse().map_err(|_| err("size"))?;
            let path = format!("/tmp/{name}");
            let copied = io::copy(
                &mut fs::File::open(device)?.take(n),
                &mut fs::File::create(&path)?,
            )?;
            if copied != n {
                return Err(err("short block device"));
            }
            bb(&["chmod", "755", &path])?;
            let r = Command::new(&path)
                .env_clear()
                .env("HOME", "/home/fixture")
                .env("PATH", "/bin")
                .env("DISABLE_AUTOUPDATER", "1")
                .arg("--version")
                .output()?;
            out.write_all(&r.stdout)?;
            out.write_all(&r.stderr)?;
            writeln!(out, "EXIT {}", r.status.code().unwrap_or(-1))?;
            fs::remove_file(path)?;
        }
        _ => return Err(err("unrecognized operation")),
    }
    Ok(())
}
fn boot() -> R<()> {
    env::set_var("PATH", "/bin");
    bb(&["mount", "-t", "proc", "proc", "/proc"])?;
    bb(&["mount", "-t", "sysfs", "sysfs", "/sys"])?;
    bb(&["mount", "-t", "devtmpfs", "devtmpfs", "/dev"])?;
    for module in fs::read_to_string("/modules/order")?.lines() {
        bb(&["insmod", module])?;
    }
    bb(&["hostname", "l3-guest"])?;
    bb(&["ip", "link", "set", "lo", "up"])?;
    let args = fs::read_to_string("/proc/cmdline")?;
    let mode = args
        .split_whitespace()
        .find_map(|x| x.strip_prefix("spike.mode="))
        .ok_or_else(|| err("mode"))?;
    if mode == "writer" || mode == "rescue" {
        let start = Instant::now();
        while !fs::metadata("/dev/vda")
            .map(|x| x.file_type().is_block_device())
            .unwrap_or(false)
        {
            if start.elapsed() > Duration::from_secs(5) {
                return Err(err("missing block"));
            }
            thread::sleep(Duration::from_millis(10));
        }
        if mode == "writer" {
            let status = Command::new("/bin/mke2fs")
                .args(["-q", "-t", "ext4", "/dev/vda"])
                .status()?;
            if !status.success() {
                return Err(err("mke2fs failed"));
            }
        }
        bb(&[
            "mount",
            "-t",
            "ext4",
            "-o",
            if mode == "rescue" {
                "ro,noload,nodev,nosuid"
            } else {
                "rw,nodev,nosuid"
            },
            "/dev/vda",
            "/workspace",
        ])?;
        if mode == "writer" {
            bb(&["chown", "1000:1000", "/workspace"])?;
            env::set_var("HTTPS_PROXY", "http://127.0.0.1:9180");
            env::set_var("NO_PROXY", "127.0.0.1,localhost");
            bridge("127.0.0.1:9180", b'P')?;
            bridge("127.0.0.1:9181", b'B')?;
        }
    }
    let l = listener()?;
    let mut ready = vsconnect(7000)?;
    ready.write_all(b"Ready\n")?;
    let mut echo = [0; 6];
    ready.read_exact(&mut echo)?;
    if &echo != b"Ready\n" {
        return Err(err("echo mismatch"));
    }
    ready.write_all(b"OK\n")?;
    drop(ready);
    loop {
        let fd = unsafe {
            ok(libc::accept4(
                l.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            ))?
        };
        let mode = mode.to_owned();
        thread::spawn(move || {
            if let Err(e) = cmd(unsafe { fs::File::from_raw_fd(fd) }, &mode) {
                eprintln!("guest operation: {e}");
            }
        });
    }
}
fn main() {
    if env::args().nth(1).as_deref() == Some("probe") {
        isolation().unwrap();
    } else if let Err(e) = boot() {
        eprintln!("GUEST_BOOT_FAILED: {e}");
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }
}
