//! Each rejection control owns both ends of an anonymous socketpair. Only those endpoints see it.
use anyhow::{ensure, Context, Result};
use atomium_vm_proto::{rights::receive_until, HelperToHost};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};
#[derive(Clone, Copy)]
enum Case {
    Truncated,
    Misplaced,
    Surplus,
    Timeout,
}

pub(super) fn verify_rejection() -> Result<()> {
    for case in [
        Case::Truncated,
        Case::Misplaced,
        Case::Surplus,
        Case::Timeout,
    ] {
        let (mut sender, mut receiver) = UnixStream::pair()?;
        let (right, mut observer) = UnixStream::pair()?;
        observer
            .set_read_timeout(Some(Duration::from_secs(1)))
            .context("observer timeout")?;
        sender
            .set_read_timeout(Some(Duration::from_secs(1)))
            .context("wire timeout")?;
        if matches!(case, Case::Misplaced) {
            sender.write_all(&[0])?;
        }
        let count = if matches!(case, Case::Surplus) { 2 } else { 1 };
        let rights = [right.as_raw_fd(); 2];
        let mut word = [0u8; 1];
        let mut io = libc::iovec {
            iov_base: word.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        // Both supplied rights refer to our own socket. EOF on its other end proves every copy closed.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut io;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            let size = std::mem::size_of_val(&rights[..count]) as u32;
            let space = libc::CMSG_SPACE(size);
            msg.msg_controllen = space as _;
            ensure!(
                space as usize <= std::mem::size_of_val(&control),
                "control too small"
            );
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size) as _;
            std::ptr::copy_nonoverlapping(
                rights.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                size as usize,
            );
            ensure!(
                libc::sendmsg(sender.as_raw_fd(), &msg, 0) == 1,
                "local control send failed"
            );
        }
        drop(right);
        if matches!(case, Case::Truncated) {
            sender
                .shutdown(Shutdown::Write)
                .context("writer shutdown")?;
        }
        let err = receive_until::<HelperToHost>(
            &mut receiver,
            1,
            Instant::now() + Duration::from_millis(150),
        )
        .err()
        .ok_or_else(|| anyhow::anyhow!("invalid local control accepted"))?;
        let expected = match case {
            Case::Truncated => io::ErrorKind::UnexpectedEof,
            Case::Timeout => io::ErrorKind::TimedOut,
            Case::Surplus | Case::Misplaced => io::ErrorKind::InvalidData,
        };
        ensure!(err.kind() == expected, "incorrect descriptor refusal");

        ensure!(
            observer.read(&mut [0]).context("right EOF")? == 0,
            "received right retained"
        );
        // The frame reader exits on error and drops its endpoint; Darwin can leave
        // a peer which has half-closed waiting for that final close.
        drop(receiver);
        ensure!(
            sender.read(&mut [0]).context("wire EOF")? == 0,
            "wire retained"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn local_rejections_release_every_owned_descriptor() {
        super::verify_rejection().unwrap();
    }
}
