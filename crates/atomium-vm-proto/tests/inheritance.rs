//! A real fork/exec witness. The positive control deliberately inherits one
//! synthetic socket so a broken detector cannot silently pass the stress loop.
use atomium_vm_proto::{
    rights::{receive, send, spawn_fd_lock},
    HelperToHost, Purpose,
};
use std::{
    ffi::CString,
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd},
        unix::{
            ffi::OsStrExt,
            net::{UnixListener, UnixStream},
        },
    },
    sync::{Arc, Barrier},
    thread,
};

#[test]
fn exec_witness() {
    let Ok(path) = std::env::var("ATOMIUM_FD_WITNESS") else {
        return;
    };
    let expected = std::env::var("EXPECT_PRESENT").unwrap() == "1";
    let mut found = false;
    for raw in 3..unsafe { libc::getdtablesize() } {
        if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
            continue;
        }
        let fd = unsafe { BorrowedFd::borrow_raw(raw) };
        if let Ok(copy) = fd.try_clone_to_owned() {
            if UnixStream::from(copy)
                .peer_addr()
                .ok()
                .and_then(|a| a.as_pathname().map(|p| p == std::path::Path::new(&path)))
                == Some(true)
            {
                found = true;
                break;
            }
        }
    }
    assert_eq!(found, expected);
}
fn fork_exec(path: &std::path::Path, present: bool, control: Option<&UnixStream>) {
    let exe = CString::new(std::env::current_exe().unwrap().as_os_str().as_bytes()).unwrap();
    let args = [
        exe.as_ptr(),
        c"--exact".as_ptr(),
        c"exec_witness".as_ptr(),
        std::ptr::null(),
    ];
    let marker = CString::new(format!("ATOMIUM_FD_WITNESS={}", path.display())).unwrap();
    let yes = if present {
        c"EXPECT_PRESENT=1"
    } else {
        c"EXPECT_PRESENT=0"
    };
    let env = [marker.as_ptr(), yes.as_ptr(), std::ptr::null()];
    let guard = spawn_fd_lock();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            if let Some(s) = control {
                if libc::fcntl(s.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    libc::_exit(125)
                }
            }
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
            libc::dup2(null, libc::STDOUT_FILENO);
            libc::execve(exe.as_ptr(), args.as_ptr(), env.as_ptr());
            libc::_exit(126)
        }
    }
    drop(guard);
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}
#[test]
fn concurrent_receivers_never_leak_handoff_into_exec() -> io::Result<()> {
    let directory = std::env::temp_dir().join(format!("l3-1-verify-fds-{}", std::process::id()));
    std::fs::create_dir(&directory)?;
    let path = directory.join("peer");
    let listener = UnixListener::bind(&path)?;
    let client = UnixStream::connect(&path)?;
    let (_peer, _) = listener.accept()?;
    fork_exec(&path, true, Some(&client));
    let barrier = Arc::new(Barrier::new(5));
    let running = std::sync::atomic::AtomicBool::new(true);
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..4 {
            let b = barrier.clone();
            let client = &client;
            let running = &running;
            workers.push(scope.spawn(move || {
                let (mut tx, mut rx) = UnixStream::pair().unwrap();
                let msg = HelperToHost::Connected {
                    conn_id: 1,
                    purpose: Purpose::Control,
                };
                b.wait();
                let mut received = 0;
                while running.load(std::sync::atomic::Ordering::Acquire) {
                    send(&mut tx, 1, &msg, Some(client.as_fd())).unwrap();
                    let (_, fd) = receive::<HelperToHost>(&mut rx, 1).unwrap();
                    drop(fd);
                    received += 1;
                }
                received
            }));
        }
        barrier.wait();
        for _ in 0..32 {
            fork_exec(&path, false, None)
        }
        running.store(false, std::sync::atomic::Ordering::Release);
        for w in workers {
            assert!(w.join().unwrap() > 0)
        }
    });
    drop(listener);
    std::fs::remove_file(path)?;
    std::fs::remove_dir(directory)
}
