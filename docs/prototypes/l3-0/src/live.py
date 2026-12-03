import os
import re
import select
import socket
import subprocess
import time
from pathlib import Path
from itertools import count

T = Path("tmp")
seq = count()
helpers = []


def now():
    return time.monotonic_ns()


def ms(start):
    return round((now() - start) / 1e6, 3)


def processes():
    rows = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True)
    out = {}
    for row in rows.splitlines():
        parts = row.strip().split(None, 3)
        if len(parts) == 4:
            out[int(parts[0])] = (int(parts[1]), int(parts[2]), parts[3])
    return out


def xpcs(p=None):
    return {
        pid
        for pid, info in (p if p is not None else processes()).items()
        if info[2].rsplit("/", 1)[-1] == "com.apple.Virtualization.VirtualMachine"
    }


def wait_gone(vms, ids, start, limit=12):
    end = time.monotonic() + limit
    helper_ms = None
    xpc_ms = None
    while time.monotonic() < end:
        if helper_ms is None and all(v.p.poll() is not None for v in vms):
            helper_ms = ms(start)
        if xpc_ms is None and not ids.intersection(processes()):
            xpc_ms = ms(start)
        if helper_ms is not None and xpc_ms is not None:
            break
        time.sleep(0.008)
    return {
        "helper_exit_ms": helper_ms,
        "xpc_exit_ms": xpc_ms,
        "all_exit_ms": max(helper_ms, xpc_ms)
        if None not in (helper_ms, xpc_ms)
        else None,
        "helper_returns": [v.p.poll() for v in vms],
        "observed_xpc_count": len(ids),
    }


class VM:
    def __init__(self, mode="minimal", ram=256, disks=()):
        self.ctrl, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.log = T / f"serial-{os.getpid()}-{next(seq)}"
        with self.log.open("wb") as log:
            self.start = now()
            self.p = subprocess.Popen(
                [
                    "tmp/macos-vm-host-spike",
                    str(other.fileno()),
                    mode,
                    str(ram),
                    *disks,
                ],
                pass_fds=(other.fileno(),),
                stdout=subprocess.PIPE,
                stderr=log,
                start_new_session=True,
                env={"PATH": "/usr/bin:/bin", "HOME": str((T / "home").resolve())},
            )
        other.close()
        helpers.append(self)

    def ready(self):
        if select.select([self.p.stdout], [], [], 45)[0]:
            msg = self.p.stdout.readline().strip()
            if msg == b"READY":
                self.boot_ms = ms(self.start)
                return self.boot_ms
            raise RuntimeError(f"helper startup: {msg!r}, rc={self.p.poll()}")
        raise RuntimeError("vsock Ready timed out")

    def control_args(self, mode="cmd", cmd="PING"):
        return ["tmp/target/release/control-spike", str(self.ctrl.fileno()), mode, cmd]

    def cmd(self, cmd="PING", payload=b"", mode="cmd", timeout=65):
        p = subprocess.run(
            self.control_args(mode, cmd),
            pass_fds=(self.ctrl.fileno(),),
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        if p.returncode:
            raise RuntimeError(
                f"Rust tester {cmd.split()[0]} rc={p.returncode} stderr="
                + p.stderr.decode(errors="replace")[:240]
            )
        return p.stdout

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(timeout=8)
        self.ctrl.close()
        self.p.stdout.close()


def close_all():
    for v in helpers:
        v.close()


def fds(pid):
    cp = subprocess.run(
        ["lsof", "-nP", "-a", "-p", str(pid), "-Fft"], capture_output=True, check=True
    )
    return {int(n) for n in re.findall(rb"(?m)^f(\d+)$", cp.stdout)}


if __name__ == "__main__":
    try:
        old = xpcs()
        v = VM()
        print("ready", v.ready(), flush=True)
        print("xpc", len(xpcs() - old), flush=True)
        print(v.cmd())
        print(v.cmd("STOP"))
        print(v.p.wait(timeout=8))
    finally:
        close_all()
