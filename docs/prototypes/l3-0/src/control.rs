use std::{
    env,
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    time::Instant,
};
extern "C" {
    fn receive_frame(fd: i32, s: *mut i8, cap: i32, pass: *mut i32) -> i32;
    fn send_frame(fd: i32, s: *const i8, pass: i32) -> i32;
}
fn exchange(fd: i32, msg: &str) -> io::Result<(String, Option<File>)> {
    let m = CString::new(msg).unwrap();
    let mut buf = [0i8; 256];
    let mut pass = -1;
    if unsafe { send_frame(fd, m.as_ptr(), -1) } < 0
        || unsafe { receive_frame(fd, buf.as_mut_ptr(), 256, &mut pass) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_str()
            .unwrap()
            .to_owned(),
        (pass >= 0).then(|| unsafe { File::from_raw_fd(pass) }),
    ))
}
fn main() -> io::Result<()> {
    let a: Vec<_> = env::args().collect();
    let fd: i32 = a[1].parse().unwrap();
    let mode = &a[2];
    let (open, sock) = exchange(
        fd,
        if mode == "drop" {
            "open 1 drop"
        } else {
            "open 1 hold"
        },
    )?;
    let mut s = sock.ok_or_else(|| io::Error::other(open.clone()))?;
    let flags = unsafe { libc::fcntl(s.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err(io::Error::other("missing CLOEXEC"));
    }
    let timeout = libc::timeval {
        tv_sec: 45,
        tv_usec: 0,
    };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&timeout as *const libc::timeval).cast(),
                    size_of_val(&timeout) as _,
                )
            },
            0
        );
    }
    if mode == "drop" {
        let (state, _) = exchange(fd, "barrier")?;
        let mut pong = [0; 5];
        let written = s.write_all(b"PING\n");
        let read = if written.is_ok() {
            s.read(&mut pong)
        } else {
            Ok(0)
        };
        println!(
            "object={state} cloexec={} write_errno={} read_bytes={} read_errno={} pong={}",
            flags & 1,
            written.err().and_then(|e| e.raw_os_error()).unwrap_or(0),
            read.as_ref().copied().unwrap_or(0),
            read.err().and_then(|e| e.raw_os_error()).unwrap_or(0),
            &pong == b"PONG\n"
        );
        return Ok(());
    }
    if mode == "bulk" {
        println!(
            "helper_fd={} rust_fd={} flags={}",
            open.split_whitespace().nth(1).unwrap(),
            s.as_raw_fd(),
            flags
        );
        io::stdout().flush()?;
        io::stdin().read_exact(&mut [0u8; 1])?;
        const MIB: usize = 64;
        let buf = [90; 65536];
        writeln!(s, "BULK {}", MIB << 20)?;
        let start = Instant::now();
        for _ in 0..(MIB << 20) / buf.len() {
            s.write_all(&buf)?;
        }
        let mut ack = [0; 4];
        s.read_exact(&mut ack)?;
        assert_eq!(&ack, b"ACK\n");
        let elapsed = start.elapsed().as_secs_f64();
        println!(
            "bytes={} elapsed_ms={:.3} mib_per_s={:.3} flags={} helper_fd={}",
            MIB << 20,
            1000. * elapsed,
            MIB as f64 / elapsed,
            flags,
            open.split_whitespace().nth(1).unwrap()
        );
    } else {
        writeln!(s, "{}", a[3])?;
        io::copy(&mut io::stdin().lock(), &mut s)?;
        let mut buf = [0; 65536];
        let mut output = io::stdout().lock();
        loop {
            let n = s.read(&mut buf)?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n])?;
            output.flush()?;
        }
    }
    drop(s);
    if a.get(3).map(String::as_str) != Some("STOP") {
        assert_eq!(exchange(fd, "release 1")?.0, "released");
    }
    Ok(())
}
