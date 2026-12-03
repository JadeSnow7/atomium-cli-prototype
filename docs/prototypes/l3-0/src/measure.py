import concurrent.futures as cf
import hashlib
import io
import json
import os
import pwd
import re
import struct
import subprocess
import sys
from pathlib import Path, PurePosixPath
from live import T, VM, close_all, fds, ms, now, processes, wait_gone, xpcs
from gateway import Gateway


def save(name, result):
    (T / (name + ".json")).write_text(json.dumps(result, indent=2) + "\n")


def sha(p):
    return hashlib.file_digest(p.open("rb"), "sha256").hexdigest()


def onexit(v, ids, action):
    start = now()
    if action == "kill":
        v.p.kill()
    else:
        reply = v.cmd("STOP")
        if reply != b"POWEROFF\n":
            raise ValueError("poweroff acknowledgement")
    return wait_gone([v], ids, start)


def e1():
    baseline = xpcs()
    v = VM()
    boot = v.ready()
    p = processes()
    ids = xpcs(p) - baseline
    if len(ids) != 1:
        raise ValueError("ambiguous single XPC attribution")
    x = next(iter(ids))
    ping = v.cmd() == b"PONG\n"
    normal = onexit(v, ids, "stop")
    v.close()
    e = {
        "cold_start_ms": boot,
        "baseline_xpc_count": len(baseline),
        "helper_pid": v.p.pid,
        "xpc_pid": x,
        "helper_rss_kib": p[v.p.pid][1],
        "xpc_rss_kib": p[x][1],
        "host_to_guest_ping": ping,
        "guest_to_host_ready_echo": True,
        "normal_poweroff": normal,
    }
    v = VM()
    e["kill_vm_ready_ms"] = v.ready()
    ids = xpcs() - baseline
    if len(ids) != 1:
        raise ValueError("ambiguous killed XPC")
    e["sigkill_pids"] = {"helper": v.p.pid, "xpc": next(iter(ids))}
    e["sigkill"] = onexit(v, ids, "kill")
    v.close()
    save("e1", e)
    start = now()
    with cf.ThreadPoolExecutor(8) as pool:

        def launch(_):
            vm = VM()
            try:
                return vm, vm.ready(), None
            except Exception as ex:
                return vm, None, str(ex)

        wave = list(pool.map(launch, range(8)))
        vms = [row[0] for row in wave]
        ids = xpcs() - baseline
        all_ready_ms = ms(start)
        t = now()
        futures = [pool.submit(v.p.kill) for v in vms if v.p.poll() is None]
        for f in futures:
            f.result()
        shutdown = wait_gone(vms, ids, t)
        inclusive_ms = ms(start)
    group = {
        "ready_count": sum(r[1] is not None for r in wave),
        "ready_ms": [r[1] for r in wave],
        "errors": [r[2] for r in wave if r[2]],
        "helper_pids": [v.p.pid for v in vms],
        "xpc_pids": sorted(ids),
        "all_ready_ms": all_ready_ms,
        "kill_to_all_exit": shutdown,
        "launch_to_all_exit_ms": inclusive_ms,
        "baseline_xpcs_preserved": baseline <= xpcs(),
    }
    qualified = (
        group["ready_count"] == len(ids) == 8
        and shutdown["helper_returns"] == [-9] * 8
        and shutdown["all_exit_ms"] is not None
        and group["baseline_xpcs_preserved"]
    )
    group["fuse_le_5000_ms"] = qualified and shutdown["all_exit_ms"] <= 5000
    group["including_boot_le_5000_ms"] = qualified and inclusive_ms <= 5000
    e["parallel_8"] = group
    e["pass"] = bool(
        ping
        and normal["helper_returns"] == [0]
        and normal["all_exit_ms"]
        and e["sigkill"]["helper_returns"] == [-9]
        and e["sigkill"]["all_exit_ms"]
        and group["fuse_le_5000_ms"]
    )
    save("e1", e)


def kv(raw):
    return dict(x.split("=", 1) for x in raw.decode().strip().split() if "=" in x)


def e2():
    base = xpcs()
    v = VM()
    v.ready()
    assert v.cmd() == b"PONG\n"
    before = fds(v.p.pid)
    with subprocess.Popen(
        v.control_args("bulk"),
        pass_fds=(v.ctrl.fileno(),),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as rust:
        if not __import__("select").select([rust.stdout], [], [], 8)[0]:
            rust.kill()
            raise RuntimeError("FD handoff timeout")
        info = kv(rust.stdout.readline())
        live_helper = fds(v.p.pid)
        live_rust = fds(rust.pid)
        raw, err = rust.communicate(b"1", timeout=30)
        if rust.returncode:
            raise RuntimeError("bulk failure " + err.decode()[:200])
    bulk = kv(raw)
    after = fds(v.p.pid)
    eof = int(v.cmd("EOF"))
    drop = kv(v.cmd(mode="drop"))
    idle = fds(v.p.pid)
    rust_lsof = subprocess.run(
        ["lsof", "-nP", "-a", "-p", str(rust.pid), "-Ff"], capture_output=True
    )
    held_fd = int(info["helper_fd"])
    e = {
        "transport": "AF_UNIX/SOCK_STREAM; u32 BE length; SCM_RIGHTS; receiver F_SETFD then F_GETFD",
        "retained": {
            "bytes": int(bulk["bytes"]),
            "transfer_ms": float(bulk["elapsed_ms"]),
            "mib_per_s": float(bulk["mib_per_s"]),
            "fd_cloexec": int(info["flags"]) & 1 == 1,
            "peer_read_after_release": eof,
            "release_ack": True,
            "lsof": {
                "helper_fd": held_fd,
                "helper_pid": v.p.pid,
                "rust_pid": rust.pid,
                "rust_fd": int(info["rust_fd"]),
                "helper_seen_live": held_fd in live_helper,
                "rust_seen_live": int(info["rust_fd"]) in live_rust,
                "helper_fd_absent_after_release": held_fd not in after,
                "helper_numeric_fd_counts": [
                    len(before),
                    len(live_helper),
                    len(after),
                    len(idle),
                ],
                "helper_added_after_release": sorted(after - before),
                "helper_added_after_both": sorted(idle - before),
                "rust_lsof_after_exit_rc": rust_lsof.returncode,
            },
        },
        "immediate_drop": {
            "weak_reference_nil": drop["object"] == "deallocated",
            "fd_cloexec": drop["cloexec"] == "1",
            "write_errno": int(drop["write_errno"]),
            "read_bytes": int(drop["read_bytes"]),
            "read_errno": int(drop["read_errno"]),
            "pong": drop["pong"] == "true",
        },
    }
    e["pass"] = bool(
        e["retained"]["fd_cloexec"]
        and eof == 0
        and held_fd in live_helper
        and held_fd not in after
        and int(info["rust_fd"]) in live_rust
        and not (idle - before)
        and rust_lsof.returncode == 1
        and e["immediate_drop"]["weak_reference_nil"]
    )
    save("e2", e)
    onexit(v, xpcs() - base, "stop")


def decode_export(stream, root):
    f = io.BytesIO(stream)

    def get(n):
        b = f.read(n)
        if len(b) != n:
            raise ValueError("truncated export")
        return b

    denied = {}
    files = []
    while (kind := get(1)) != b"E":
        n, size = struct.unpack(">II", get(8))
        if not (0 < n <= 4096 and size <= 65536):
            raise ValueError("export frame limit")
        name = get(n).decode()
        body = get(size)
        path = PurePosixPath(name)
        if path.is_absolute() or any(s in ("", ".", "..") for s in name.split("/")):
            raise ValueError("invalid relative path")
        if any(s.casefold() == ".git" for s in path.parts):
            denied[name] = "reserved_path"
            continue
        if kind == b"L":
            denied[name] = "symlink_rejected"
            continue
        if kind != b"F":
            raise ValueError("unrecognized export type")
        target = root / path
        target.parent.mkdir(exist_ok=True, parents=True)
        with target.open("xb") as o:
            o.write(body)
        files.append(name)
    if f.read():
        raise ValueError("trailing export bytes")
    return files, denied


def scan(raw, user, uuid, token):
    return {
        "username": user in raw,
        "personal_path": b"/Users/" in raw,
        "hardware_uuid": uuid.lower() in raw.lower()
        or uuid.lower().replace(b"-", b"") in raw.lower(),
        "host_canary": token in raw,
    }


def flags_table(raw):
    table = {}
    for line in raw.decode().splitlines():
        k, v = line.split("\t", 1)
        table[k] = None if v == "ABSENT" else bytes.fromhex(v)
    return table


def chain():
    baseline = xpcs()
    disk = T / "workspace.ext4"
    with disk.open("wb") as f:
        f.truncate(64 << 20)
    e = {
        "bytes_before_boot": disk.stat().st_size,
        "allocated_before": disk.stat().st_blocks * 512,
    }
    user = pwd.getpwuid(os.getuid()).pw_name.encode()
    output = subprocess.check_output(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
    uuid = re.search(rb'"IOPlatformUUID"\s*=\s*"([0-9a-f-]+)"', output, re.I)[1]
    gateway = Gateway()
    try:
        v = VM("writer", 512, (str(disk),))
        e["writer_ready_ms"] = v.ready()
        e["writer_mount"] = v.cmd("MOUNT").decode().splitlines()
        payload = (
            b"Atomium offline rescue fixture\n"
            + os.urandom(1753).hex().encode()
            + b"\n"
        )
        e["import_bytes"] = len(payload)
        e["import_sha256"] = hashlib.sha256(payload).hexdigest()
        start = now()
        e["sync_ack"] = v.cmd("IMPORT " + str(len(payload)), payload) == b"SYNCED\n"
        e["import_and_sync_ms"] = ms(start)
        # Capture all probe output in memory until it passes privacy checks.
        start = now()
        raw = v.cmd("PROBES")
        probe_ms = ms(start)
        start = now()
        fields = flags_table(v.cmd("IDENTITY"))
        identity_ms = ms(start)
        identity = b"\n".join(x for x in fields.values() if x is not None)
        if any(scan(raw, user, uuid, gateway.token).values()):
            raise ValueError("sensitive probe output")
        parsed = {}
        for line in raw.decode().splitlines():
            k, val = re.split(r"[:=]", line, maxsplit=1)
            parsed[k] = val.strip()
        e5 = {
            "probe_round_trip_ms": probe_ms,
            "identity_round_trip_ms": identity_ms,
            "probe": parsed,
            "interfaces": fields["net"].decode().split(","),
            "dmi_present": fields["dmi_present"] == b"true",
            "identity_fields": sorted(fields),
            "machine_id_present": fields["/etc/machine-id"] is not None,
            "identity_scan": scan(identity, user, uuid, gateway.token),
        }
        start = now()
        tls = v.cmd("PROXY")
        tls_ms = ms(start)
        chunks = []
        received = []
        sse_start = now()
        with subprocess.Popen(
            v.control_args(cmd="SSE"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(v.ctrl.fileno(),),
        ) as rust:
            for line in rust.stdout:
                chunks.append(line)
                if line.startswith(b"data:"):
                    received.append(now())
            if rust.wait(timeout=15):
                raise ValueError("Rust SSE stream failed")
        sse_ms = ms(sse_start)
        sse = b"".join(chunks)
        all_opts = {
            "tls": tls,
            "sse": sse,
            "guest_env_identity": identity,
            "guest_probe_output": raw,
            "vm_serial": v.log.read_bytes(),
            "gateway_logs": " ".join(gateway.logs).encode(),
        }
        scans = {
            k: scan(blob, user, uuid, gateway.token) for k, blob in all_opts.items()
        }
        e4 = {
            "https_connect_tls_get_ms": tls_ms,
            "sse_request_to_exit_ms": sse_ms,
            "https_proxy": fields["env/HTTPS_PROXY"].decode(),
            "no_proxy": fields["env/NO_PROXY"].decode(),
            "resolv_conf_bytes": len(fields["/etc/resolv.conf"]),
            "connect_tls_ok": tls == b"TUNNEL\nCURL_EXIT 0\n",
            "events": dict(gateway.events),
            "sse_expected_frames": sse
            == b"data: one\n\ndata: two\n\ndata: [DONE]\n\nCURL_EXIT 0\n",
            "sse_arrival_ms_from_first": [
                round((ts - received[0]) / 1e6, 3) for ts in received
            ],
            "first_frame_before_final_send": bool(
                received and len(gateway.sent) == 3 and received[0] < gateway.sent[-1]
            ),
            "identity_and_canary_scans": scans,
            "scanned_bytes": {k: len(blob) for k, blob in all_opts.items()},
            "gateway_errors": gateway.logs,
        }
        e4["pass"] = all(
            [
                e4["connect_tls_ok"],
                e4["sse_expected_frames"],
                e4["first_frame_before_final_send"],
                e4["events"].get("guest_placeholder_verified"),
                e4["events"].get("upstream_received_host_token"),
                e4["resolv_conf_bytes"] == 0,
                not any(any(x.values()) for x in scans.values()),
            ]
        )
        e5["output_scan"] = scans["guest_probe_output"]
        e5["serial_scan"] = scans["vm_serial"]
        e5["pass"] = all(
            [
                parsed.get("root_uid") == "0",
                parsed.get("root_vsock") == "true",
                set(parsed.get("Uid", "").split()) == {"1000"},
                parsed.get("NoNewPrivs") == "1",
                int(parsed.get("CapEff", "1"), 16) == 0,
                parsed.get("Seccomp") == "2",
                parsed.get("workspace_rw") == "true",
                parsed.get("external_errno") == "101",
                parsed.get("vsock_errno") == "1",
                int(parsed.get("unlisted_errno", "0")) in (104, 111),
                parsed.get("probe_exit") == "0",
                e5["interfaces"] == ["lo"],
                not any(
                    any(x.values())
                    for x in [e5["identity_scan"], e5["output_scan"], e5["serial_scan"]]
                ),
            ]
        )
        save("e4", e4)
        save("e5", e5)
        ids = xpcs() - baseline
        assert len(ids) == 1
        e["writer_pid"] = v.p.pid
        e["writer_xpc"] = next(iter(ids))
        e["writer_sigkill"] = onexit(v, ids, "kill")
        v.close()
        assert (
            e["writer_sigkill"]["helper_returns"] == [-9]
            and e["writer_sigkill"]["all_exit_ms"] is not None
        )
        e["retained_bytes"] = disk.stat().st_size
        e["retained_allocated_bytes"] = disk.stat().st_blocks * 512
        e["disk_before_ro_sha256"] = sha(disk)
        reader = VM("rescue", 512, (str(disk),))
        e["extractor_ready_ms"] = reader.ready()
        ids = xpcs() - baseline
        assert len(ids) == 1
        e["extractor_pid"] = reader.p.pid
        e["extractor_xpc"] = next(iter(ids))
        e["readonly_mount"] = reader.cmd("MOUNT").decode().splitlines()
        e["write_errno"] = int(reader.cmd("READONLY"))
        root = T / "recovered"
        root.mkdir(exist_ok=True)
        # Unique output roots also make repeated runs independent.
        import tempfile

        dest = Path(tempfile.mkdtemp(dir=root))
        start = now()
        stream = reader.cmd("EXPORT")
        files, denied = decode_export(stream, dest)
        e["export_and_decode_ms"] = ms(start)
        e["export_bytes"] = len(stream)
        e["recovered_files"] = files
        e["rejections"] = denied
        e["recovered_sha256"] = sha(dest / "rescued.txt")
        e["byte_for_byte_equal"] = (dest / "rescued.txt").read_bytes() == payload
        e["extractor_poweroff"] = onexit(reader, ids, "stop")
        reader.close()
        e["disk_after_ro_sha256"] = sha(disk)
        e["disk_unchanged"] = e["disk_before_ro_sha256"] == e["disk_after_ro_sha256"]
        e["pass"] = all(
            [
                e["sync_ack"],
                e["write_errno"] == 30,
                e["byte_for_byte_equal"],
                e["disk_unchanged"],
                e["readonly_mount"][-1] == "1",
                e["writer_mount"][-1] == "0",
                files == ["rescued.txt"],
                denied
                == {
                    ".GIT/hooks/pre-commit": "reserved_path",
                    "escape": "symlink_rejected",
                },
                e["writer_xpc"] != e["extractor_xpc"],
                e["extractor_poweroff"]["helper_returns"] == [0],
            ]
        )
        save("e3", e)
        evidence = (
            (T / "e3.json").read_bytes()
            + (T / "e4.json").read_bytes()
            + (T / "e5.json").read_bytes()
        )
        assert not any(scan(evidence, user, uuid, gateway.token).values())
    finally:
        gateway.close()


def versions():
    inventory = json.loads((T / "inventory.json").read_text())
    base = xpcs()
    vm = VM("versions", 1536, ("tmp/codex.disk", "tmp/claude.disk"))
    ready = vm.ready()
    e = {}
    for tool, device in [("codex", "/dev/vda"), ("claude", "/dev/vdb")]:
        start = now()
        size = inventory[tool]["guest_binary"]["bytes"]
        result = vm.cmd(f"VERSION {tool} {device} {size}").decode().strip()
        if "/Users/" in result:
            raise RuntimeError("unsanitized output")
        e[tool] = {
            "command": tool + " --version",
            "output": result,
            "elapsed_ms": ms(start),
            "pass": result.splitlines() == [inventory["host_versions"][tool], "EXIT 0"],
        }
    e["ready_ms"] = ready
    e["poweroff"] = onexit(vm, xpcs() - base, "stop")
    save("versions", e)


if __name__ == "__main__":
    actions = {"e1": e1, "e2": e2, "chain": chain, "versions": versions}
    try:
        actions[sys.argv[1]]()
    finally:
        close_all()
