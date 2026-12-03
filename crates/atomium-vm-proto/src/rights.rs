//! A single reader and a single serialized writer per private helper channel.
//! No syscall waits for peer progress while holding the process spawn lock.
use crate::{decode, encode, invalid, length, HelperToHost, HostToHelper};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    io,
    mem::{size_of, zeroed},
    net::Shutdown,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    ptr,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};
const TIMEOUT: Duration = Duration::from_secs(5);
static SPAWN_FD_LOCK: Mutex<()> = Mutex::new(());
pub fn spawn_fd_lock() -> MutexGuard<'static, ()> {
    SPAWN_FD_LOCK.lock().expect("spawn fd lock poisoned")
}
pub fn with_spawn_guard<T>(spawn: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let _lock = spawn_fd_lock();
    spawn()
}

mod sealed {
    pub trait Sealed {}
}
pub trait FdMessage: sealed::Sealed + Serialize + DeserializeOwned {
    fn needs_fd(&self) -> bool;
}
impl sealed::Sealed for HostToHelper {}
impl FdMessage for HostToHelper {
    fn needs_fd(&self) -> bool {
        false
    }
}
impl sealed::Sealed for HelperToHost {}
impl FdMessage for HelperToHost {
    fn needs_fd(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }
}

fn validate_fd(msg: &impl FdMessage, fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
    if msg.needs_fd() != fd.is_some() {
        return Err(invalid("descriptor count"));
    }
    if let Some(fd) = fd {
        let mut typ: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        let raw = fd.as_raw_fd();
        unsafe {
            if libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut typ as *mut libc::c_int).cast(),
                &mut len,
            ) < 0
                || typ != libc::SOCK_STREAM
                || libc::fcntl(raw, libc::F_GETFL) & libc::O_ACCMODE != libc::O_RDWR
            {
                return Err(invalid("expected duplex stream descriptor"));
            }
            let mut addr: libc::sockaddr_storage = zeroed();
            len = size_of::<libc::sockaddr_storage>() as _;
            if libc::getpeername(
                raw,
                (&mut addr as *mut libc::sockaddr_storage).cast(),
                &mut len,
            ) < 0
            {
                return Err(invalid("unconnected stream descriptor"));
            }
        }
    }
    Ok(())
}

pub(crate) fn wait(fd: RawFd, event: i16, deadline: Option<Instant>) -> io::Result<()> {
    loop {
        let timeout = if let Some(end) = deadline {
            let left = end
                .checked_duration_since(Instant::now())
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
            left.as_millis().saturating_add(1).min(i32::MAX as u128) as i32
        } else {
            -1
        };
        let mut p = libc::pollfd {
            fd,
            events: event,
            revents: 0,
        };
        match unsafe { libc::poll(&mut p, 1, timeout) } {
            0 => return Err(io::ErrorKind::TimedOut.into()),
            -1 => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
            _ => return Ok(()),
        }
    }
}
fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

// Naturally aligned ancillary storage on both Darwin (4-byte cmsg alignment)
// and Linux. msg_controllen supplies the exact permitted wire capacity.
#[repr(C)]
union Control {
    align: libc::cmsghdr,
    bytes: [u8; 4096],
}

fn send_part<G>(
    fd: RawFd,
    data: &[u8],
    right: Option<BorrowedFd<'_>>,
    end: Instant,
    admit: &mut impl FnMut() -> io::Result<G>,
) -> io::Result<usize> {
    loop {
        wait(fd, libc::POLLOUT, Some(end))?;
        let n = unsafe {
            let mut ctrl: Control = zeroed();
            let mut io = libc::iovec {
                iov_base: data.as_ptr().cast_mut().cast(),
                iov_len: data.len(),
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut io;
            msg.msg_iovlen = 1;
            if let Some(right) = right {
                msg.msg_control = ptr::addr_of_mut!(ctrl).cast();
                msg.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as _) as _;
                let c = libc::CMSG_FIRSTHDR(&msg);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as _) as _;
                ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), right.as_raw_fd());
            }
            let _permit = admit()?;
            libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
        };
        if n > 0 {
            return Ok(n as usize);
        }
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let e = io::Error::last_os_error();
        if !transient(&e) {
            return Err(e);
        }
    }
}

/// The caller owns the write side exclusively throughout this call.
pub fn send<T: FdMessage>(
    socket: &mut UnixStream,
    generation: u64,
    msg: &T,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    send_until(socket, generation, msg, fd, Instant::now() + TIMEOUT)
}
pub fn send_until<T: FdMessage>(
    socket: &mut UnixStream,
    generation: u64,
    msg: &T,
    fd: Option<BorrowedFd<'_>>,
    deadline: Instant,
) -> io::Result<()> {
    send_guarded(socket, generation, msg, fd, deadline, || Ok(()))
}

/// Recheck revocable write authority at each nonblocking sendmsg, outside the poll wait.
pub fn send_guarded<T: FdMessage, G>(
    socket: &mut UnixStream,
    generation: u64,
    msg: &T,
    fd: Option<BorrowedFd<'_>>,
    deadline: Instant,
    mut admit: impl FnMut() -> io::Result<G>,
) -> io::Result<()> {
    validate_fd(msg, fd)?;
    let body = encode(generation, msg)?;
    let header = (body.len() as u32).to_be_bytes();
    let end = deadline.min(Instant::now() + TIMEOUT);
    let sock = socket.as_raw_fd();
    let result = (|| {
        send_part(sock, &header[..1], fd, end, &mut admit)?;
        for mut remaining in [&header[1..], &body] {
            while !remaining.is_empty() {
                let n = send_part(sock, remaining, None, end, &mut admit)?;
                remaining = &remaining[n..]
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = socket.shutdown(Shutdown::Both);
    }
    result
}

// Caller holds SPAWN_FD_LOCK and passes the result of recvmsg on owned storage.
// msg_controllen and cmsg_len are socklen_t on Darwin/musl and size_t on glibc.
#[allow(clippy::unnecessary_cast)]
unsafe fn adopt(msg: &libc::msghdr, first: bool, fd: &mut Option<OwnedFd>) -> io::Result<()> {
    let mut bad = msg.msg_flags & libc::MSG_CTRUNC != 0;
    let mut c = libc::CMSG_FIRSTHDR(msg);
    let limit = msg.msg_control as usize + msg.msg_controllen as usize;
    while !c.is_null() {
        let min = libc::CMSG_LEN(0) as usize;
        let len = (*c).cmsg_len as usize;
        if len < min {
            bad = true;
            break;
        }
        if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
            let data = libc::CMSG_DATA(c);
            let bytes = (len - min).min(limit.saturating_sub(data as usize));
            bad |= bytes != size_of::<RawFd>() || !first;
            for i in 0..bytes / size_of::<RawFd>() {
                // Adopt every visible fd, including a truncated/invalid batch,
                // before returning an error or admitting a concurrent spawn.
                let raw = ptr::read_unaligned(data.add(i * size_of::<RawFd>()).cast::<RawFd>());
                let owned = OwnedFd::from_raw_fd(raw);
                if libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) < 0 || fd.is_some() {
                    bad = true
                } else {
                    *fd = Some(owned)
                }
            }
        } else {
            bad = true
        }
        c = libc::CMSG_NXTHDR(msg, c);
    }
    if bad {
        drop(fd.take());
        return Err(invalid("ancillary data rejected"));
    }
    Ok(())
}
fn receive_part(
    socket: RawFd,
    buf: &mut [u8],
    end: Option<Instant>,
    first: bool,
    fd: &mut Option<OwnedFd>,
) -> io::Result<(usize, Instant)> {
    loop {
        wait(socket, libc::POLLIN, end)?;
        let _guard = spawn_fd_lock();
        let now = Instant::now();
        if end.is_some_and(|d| now >= d) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        unsafe {
            let mut ctrl: Control = zeroed();
            let mut io = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut io;
            msg.msg_iovlen = 1;
            msg.msg_control = ptr::addr_of_mut!(ctrl).cast();
            // XNU UIPC_MAX_CMSG_FD is 512. Capture the complete OS batch
            // even though exactly one descriptor is legal on the wire.
            msg.msg_controllen = size_of::<Control>() as _;
            let n = libc::recvmsg(socket, &mut msg, libc::MSG_DONTWAIT);
            if n < 0 {
                let e = io::Error::last_os_error();
                if transient(&e) {
                    continue;
                }
                return Err(e);
            }
            adopt(&msg, first, fd)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            return Ok((n as usize, now));
        }
    }
}
pub fn receive<T: FdMessage>(
    socket: &mut UnixStream,
    generation: u64,
) -> io::Result<(T, Option<OwnedFd>)> {
    receive_with_deadline(socket, generation, None)
}
pub fn receive_until<T: FdMessage>(
    socket: &mut UnixStream,
    generation: u64,
    deadline: Instant,
) -> io::Result<(T, Option<OwnedFd>)> {
    receive_with_deadline(socket, generation, Some(deadline))
}
fn receive_with_deadline<T: FdMessage>(
    socket: &mut UnixStream,
    generation: u64,
    deadline: Option<Instant>,
) -> io::Result<(T, Option<OwnedFd>)> {
    let sock = socket.as_raw_fd();
    let result = (|| {
        let mut fd = None;
        let mut header = [0u8; 4];
        let (_, start) = receive_part(sock, &mut header[..1], deadline, true, &mut fd)?;
        let mut fill = |mut dest: &mut [u8]| -> io::Result<()> {
            while !dest.is_empty() {
                let (n, _) = receive_part(
                    sock,
                    dest,
                    Some(deadline.map_or(start + TIMEOUT, |d| d.min(start + TIMEOUT))),
                    false,
                    &mut fd,
                )?;
                dest = &mut dest[n..];
            }
            Ok(())
        };
        fill(&mut header[1..])?;
        let mut body = vec![0; length(header)?];
        fill(&mut body)?;
        let msg = decode::<T>(generation, &body)?;
        validate_fd(&msg, fd.as_ref().map(AsFd::as_fd))?;
        Ok((msg, fd))
    })();
    if result.is_err() {
        let _ = socket.shutdown(Shutdown::Both);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Purpose;
    use std::{
        io::{Read, Write},
        thread,
    };

    fn connected() -> HelperToHost {
        HelperToHost::Connected {
            conn_id: 7,
            purpose: Purpose::Control,
        }
    }
    // msg_controllen is socklen_t on Darwin/musl and size_t on glibc.
    #[allow(clippy::unnecessary_cast)]
    fn raw_rights(sock: &UnixStream, byte: u8, fds: &[RawFd]) {
        unsafe {
            let mut control: Control = zeroed();
            let mut io = libc::iovec {
                iov_base: ptr::from_ref(&byte).cast_mut().cast(),
                iov_len: 1,
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut io;
            msg.msg_iovlen = 1;
            let size = std::mem::size_of_val(fds) as u32;
            msg.msg_control = ptr::addr_of_mut!(control).cast();
            msg.msg_controllen = libc::CMSG_SPACE(size) as _;
            assert!(msg.msg_controllen as usize <= size_of::<Control>());
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(size) as _;
            ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), size as usize);
            assert_eq!(libc::sendmsg(sock.as_raw_fd(), &msg, 0), 1);
        }
    }
    fn assert_closed(mut observer: UnixStream) {
        wait(
            observer.as_raw_fd(),
            libc::POLLIN,
            Some(Instant::now() + Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(
            observer.read(&mut [0]).unwrap(),
            0,
            "installed right survived rejection"
        );
    }
    #[test]
    fn split_and_coalesced_frames_do_not_consume_the_next_right() {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        let (right, mut other) = UnixStream::pair().unwrap();
        let body = encode(8, &HelperToHost::Started).unwrap();
        for byte in (body.len() as u32).to_be_bytes().into_iter().chain(body) {
            tx.write_all(&[byte]).unwrap()
        }
        send(&mut tx, 8, &connected(), Some(right.as_fd())).unwrap();
        assert_eq!(
            receive::<HelperToHost>(&mut rx, 8).unwrap().0,
            HelperToHost::Started
        );
        let (m, fd) = receive::<HelperToHost>(&mut rx, 8).unwrap();
        assert_eq!(m, connected());
        let fd = fd.unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        UnixStream::from(fd).write_all(b"v").unwrap();
        let mut v = [0];
        other.read_exact(&mut v).unwrap();
        assert_eq!(v, *b"v");
    }
    #[test]
    fn excess_ancillary_releases_every_delivered_right() {
        let (tx, mut rx) = UnixStream::pair().unwrap();
        let (right, other) = UnixStream::pair().unwrap();
        raw_rights(&tx, 0, &[right.as_raw_fd(); 16]);
        drop(right);
        assert!(receive::<HelperToHost>(&mut rx, 1).is_err());
        assert_closed(other);
    }
    #[test]
    fn ctrunc_aborts_and_closes_visible_and_prior_fds() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let (prev, watch_prev) = UnixStream::pair().unwrap();
        let (right, watch) = UnixStream::pair().unwrap();
        raw_rights(&tx, 0, &[right.as_raw_fd(); 4]);
        drop(right);
        let mut fd = Some(OwnedFd::from(prev));
        {
            let _guard = spawn_fd_lock();
            unsafe {
                let mut ctrl: Control = zeroed();
                let mut byte = 0u8;
                let mut iov = libc::iovec {
                    iov_base: ptr::addr_of_mut!(byte).cast(),
                    iov_len: 1,
                };
                let mut msg: libc::msghdr = zeroed();
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = ptr::addr_of_mut!(ctrl).cast();
                #[cfg(target_os = "linux")]
                {
                    msg.msg_controllen = libc::CMSG_LEN(size_of::<RawFd>() as _) as _;
                }
                #[cfg(target_os = "macos")]
                {
                    msg.msg_controllen = size_of::<Control>() as _;
                }
                assert_eq!(
                    libc::recvmsg(rx.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT),
                    1
                );
                // Darwin production buffers are deliberately large enough for
                // every installable right. Inject the flag on a real batch.
                #[cfg(target_os = "macos")]
                {
                    msg.msg_flags |= libc::MSG_CTRUNC;
                }
                assert_ne!(msg.msg_flags & libc::MSG_CTRUNC, 0);
                assert!(adopt(&msg, false, &mut fd).is_err());
            }
        }
        assert!(fd.is_none());
        assert_closed(watch);
        assert_closed(watch_prev);
    }
    #[test]
    fn misplaced_rights_close_this_batch_and_previous_rights() {
        for prefix in [&[][..], &[0, 0, 9][..]] {
            let (mut tx, mut rx) = UnixStream::pair().unwrap();
            let (a, watch_a) = UnixStream::pair().unwrap();
            let (b, watch_b) = UnixStream::pair().unwrap();
            raw_rights(&tx, 0, &[a.as_raw_fd()]);
            tx.write_all(prefix).unwrap();
            raw_rights(&tx, 0, &[b.as_raw_fd()]);
            drop((a, b));
            assert!(receive::<HelperToHost>(&mut rx, 1).is_err());
            assert_closed(watch_a);
            assert_closed(watch_b);
        }
    }
    #[test]
    fn partial_frame_times_out_and_disconnects() {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        let (a, watch) = UnixStream::pair().unwrap();
        raw_rights(&tx, 0, &[a.as_raw_fd()]);
        drop(a);
        let start = Instant::now();
        let writer = thread::spawn(move || {
            for b in [0, 0, 10, b'{', b' '] {
                thread::sleep(Duration::from_millis(850));
                tx.write_all(&[b]).unwrap()
            }
            thread::sleep(Duration::from_millis(1100));
            assert_eq!(tx.read(&mut [0]).unwrap(), 0);
        });
        assert_eq!(
            receive::<HelperToHost>(&mut rx, 1).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(start.elapsed() < Duration::from_secs(7));
        assert_closed(watch);
        writer.join().unwrap();
    }
    #[test]
    fn invalid_descriptor_count_type_version_and_short_eof() {
        let (mut tx, _rx) = UnixStream::pair().unwrap();
        let (right, _) = UnixStream::pair().unwrap();
        assert!(send(&mut tx, 1, &HelperToHost::Started, Some(right.as_fd())).is_err());
        assert!(send(&mut tx, 1, &connected(), None).is_err());
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(send(&mut tx, 1, &connected(), Some(f.as_fd())).is_err());
        for corrupt in 0..6 {
            let (mut tx, mut rx) = UnixStream::pair().unwrap();
            let (right, watch) = UnixStream::pair().unwrap();
            let body = match corrupt {
                0 => encode(2, &connected()).unwrap(),
                1 => String::from_utf8(encode(1, &connected()).unwrap())
                    .unwrap()
                    .replace("\"version\":1", "\"version\":2")
                    .into_bytes(),
                2 => encode(1, &HelperToHost::Started).unwrap(),
                _ => encode(1, &connected()).unwrap(),
            };
            let size = if corrupt == 3 {
                65537
            } else {
                body.len() as u32
            };
            let header = size.to_be_bytes();
            raw_rights(&tx, header[0], &[right.as_raw_fd()]);
            drop(right);
            if corrupt != 4 {
                tx.write_all(&header[1..]).unwrap();
                if corrupt != 5 {
                    tx.write_all(&body).unwrap()
                }
            }
            tx.shutdown(Shutdown::Write).unwrap();
            assert!(receive::<HelperToHost>(&mut rx, 1).is_err());
            assert_closed(watch);
        }
    }
}
