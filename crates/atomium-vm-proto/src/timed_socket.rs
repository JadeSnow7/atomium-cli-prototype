//! A guest vsock stream with one absolute budget across all reads and writes.
use crate::rights::wait;
use std::{
    io::{self, Read, Write},
    os::fd::{AsFd, AsRawFd, BorrowedFd},
    time::{Duration, Instant},
};

pub struct TimedSocket<'a> {
    fd: BorrowedFd<'a>,
    end: Instant,
}
impl<'a> TimedSocket<'a> {
    pub fn new(socket: &'a impl AsFd, timeout: Duration) -> Self {
        Self {
            fd: socket.as_fd(),
            end: Instant::now() + timeout,
        }
    }
    fn transfer(&self, event: i16, op: impl Fn() -> isize) -> io::Result<usize> {
        loop {
            wait(self.fd.as_raw_fd(), event, Some(self.end))?;
            let n = op();
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if !matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return Err(err);
            }
        }
    }
}
impl Read for TimedSocket<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let p = bytes.as_mut_ptr();
        self.transfer(libc::POLLIN, || unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                p.cast(),
                bytes.len(),
                libc::MSG_DONTWAIT,
            )
        })
    }
}
impl Write for TimedSocket<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.transfer(libc::POLLOUT, || unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
