"""Collect local measurements, remove the experiment's scratch directory, then audit."""

import datetime
import json
import os
import platform
import pwd
import re
import shutil
import subprocess
from pathlib import Path
from live import T, processes, xpcs


def stdout(args):
    return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL).strip()


def report():
    def load(name):
        return json.loads((T / (name + ".json")).read_text())

    experiments = {"E-L3-" + str(n): load("e" + str(n)) for n in range(1, 6)}
    inv = load("inventory")
    ver = load("versions")
    e4 = experiments["E-L3-4"]
    e4["official_distribution"] = inv
    e4["guest_cli_versions"] = ver
    e4["inventory_verified"] = (
        all(v["artifact_http_status"] == 200 for v in inv["agy"]["manifests"].values())
        and bool(inv["codex"]["arm64_linux_cli_assets"])
        and len(inv["claude"]["optional_arm64_linux_packages"]) == 2
    )
    e4["pass"] = (
        e4["pass"]
        and e4["inventory_verified"]
        and all(ver[k]["pass"] for k in ["claude", "codex"])
    )
    inv["codex"]["abi"] = {
        "arm64_musl": True,
        "standalone_arm64_gnu_listed_in_pinned_release": any(
            "linux-gnu" in a for a in inv["codex"]["arm64_linux_cli_assets"]
        ),
    }
    inv["claude"]["abi"] = {"arm64_glibc": True, "arm64_musl": True}
    inv["agy"]["abi"] = {
        "arm64_glibc": bool(
            inv["agy"]["manifests"]["linux_arm64"]["artifact_header"][
                "glibc_version_references"
            ]
        ),
        "arm64_musl": True,
        "guest_execution": "not tested",
    }
    for name in ["claude", "codex"]:
        inv[name]["measured_elf"] = stdout(["file", "-b", "tmp/" + name + ".disk"])
    if (T / "versions.initial.json").exists():
        e4["initial_cli_attempt_before_fixture_fix"] = load("versions.initial")
    images = load("images")
    short_paths = {
        "controller": "tmp/target/release/control-spike",
        "guestd": "tmp/target/aarch64-unknown-linux-musl/release/guestd-spike",
        "swift_helper": "tmp/macos-vm-host-spike",
    }
    account = pwd.getpwuid(os.getuid()).pw_name.encode()
    images["fixture_binaries_identity_absent"] = {
        name: all(mark not in Path(path).read_bytes() for mark in (account, b"/Users/"))
        for name, path in short_paths.items()
    }
    images["guestd"] = stdout(
        ["file", "-b", "tmp/target/aarch64-unknown-linux-musl/release/guestd-spike"]
    )
    images["mke2fs"] = stdout(["file", "-b", "tmp/e2fsprogs/usr/sbin/mke2fs"])
    images["helper_signature_verified"] = (
        subprocess.run(
            ["codesign", "--verify", "--strict", "tmp/macos-vm-host-spike"],
            capture_output=True,
        ).returncode
        == 0
    )
    date = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    cmds = {
        "cwd": "out/l3-0-exp",
        "build": [
            "python3 src/fetch.py",
            "sh src/build.sh",
            "openssl req -x509 -newkey rsa:2048 -nodes -keyout tmp/key.pem -out tmp/cert.pem -subj /CN=allow.example.invalid -addext subjectAltName=DNS:allow.example.invalid -days 1",
            "python3 src/image.py",
        ],
        "E-L3-1": [
            "python3 src/measure.py e1",
            "ps -axo pid=,ppid=,rss=,comm=",
            "Rust control: PING, STOP",
            "kill(2) SIGKILL once per running helper; 8 concurrent submissions",
        ],
        "E-L3-2": [
            "python3 src/measure.py e2",
            *[
                "lsof -nP -a -p "
                + str(experiments["E-L3-2"]["retained"]["lsof"][k])
                + " -Fft"
                for k in ["helper_pid", "rust_pid"]
            ],
            "Rust control: bulk; EOF; drop",
        ],
        "E-L3-3": [
            "python3 src/measure.py chain",
            "mke2fs -q -t ext4 /dev/vda",
            "busybox mount -t ext4 -o rw,nodev,nosuid /dev/vda /workspace",
            "Rust control: IMPORT 3538, MOUNT; guest sync(2); helper SIGKILL",
            "busybox mount -t ext4 -o ro,noload,nodev,nosuid /dev/vda /workspace",
            "Rust control: MOUNT, READONLY, EXPORT, STOP",
        ],
        "E-L3-4": [
            "python3 src/inventory.py",
            "python3 src/measure.py chain",
            "curl --silent --show-error --fail --max-time 12 --no-buffer --cacert /etc/mock-ca.pem https://allow.example.invalid/probe",
            "curl --silent --show-error --fail --max-time 12 --no-buffer --header 'Authorization: Bearer guest-placeholder' http://127.0.0.1:9181/v1/events",
            "python3 src/measure.py versions",
            "codex --version",
            "claude --version",
            "agy --version (host only)",
        ],
        "E-L3-5": [
            "python3 src/measure.py chain",
            "Rust control: PROBES, IDENTITY",
            "/init probe (setgid/setuid 1000; PR_SET_NO_NEW_PRIVS; PR_SET_SECCOMP)",
        ],
    }
    summary = {
        "fixture": "L3-0",
        "completed_at": date,
        "commit": stdout(["git", "rev-parse", "HEAD"]),
        "host": {
            "os": "macOS " + stdout(["sw_vers", "-productVersion"]),
            "build": stdout(["sw_vers", "-buildVersion"]),
            "arch": platform.machine(),
            "ram_bytes": int(stdout(["sysctl", "-n", "hw.memsize"])),
            "swift": stdout(["swiftc", "--version"]).splitlines()[0],
            "rust": stdout(["rustc", "--version"]),
            "vm_network_devices": 0,
            "vcpus_per_vm": 1,
            "configured_mib": {
                "minimal": 256,
                "writer_and_rescue": 512,
                "versions": 1536,
            },
            "signing": "ad-hoc, com.apple.security.virtualization",
        },
        "guest_images": images,
        "commands": cmds,
        "experiments": experiments,
        "measurement_notes": [
            "Fresh VM launch to completed Ready/echo/OK exchange; host filesystem cache not evicted.",
            "Process exit times are monotonic observations using ps snapshots and Popen.poll. XPC attribution uses isolated before/after PID sets; no unrelated service is terminated.",
            "RSS is the ps resident set in KiB at Ready. Throughput is a single 64 MiB host-to-guest stream through validated ACK, excluding FD setup and Release.",
            "Rescue covers a synced file, original VM SIGKILL, fresh read-only VZ attachment and ext4 norecovery. This fixture does not run the product daemon.",
            "The proxy tunnel uses guest curl with a verified local TLS certificate. The reverse proxy and upstream are separate HTTP endpoints in the fixture; the SSE stream is synthetic.",
            "No CLI account login. The non-allowlisted port is tested by root guestd to reach the host transport. uid 1000 is independently blocked at socket creation.",
            "The first full initramfs lacked the crc32c_generic crypto provider. EXT4-fs (vda): Cannot load crc32c driver. Including the matching kernel module resolved the boot failure.",
        ],
        "tracked_clean_before": load("baseline")["tracked_clean"],
    }
    if (T / "smoke.log").is_file():
        m = re.search(rb"(?m)^ready (\d+(?:\.\d+)?)$", (T / "smoke.log").read_bytes())
        if m:
            summary["experiments"]["E-L3-1"]["first_observed_fresh_vm_ready_ms"] = (
                float(m[1])
            )
    if (T / "first_formal.json").exists():
        summary["earlier_formal_observations"] = load("first_formal")
    summary["measurement_notes"].append(
        "CLI version command timings also include copying the verified executable from its read-only block device inside the guest."
    )
    return summary


def main():
    assert (
        Path.cwd().name == "l3-0-exp"
        and Path.cwd().parent.name == "out"
        and not T.is_symlink()
    )
    result = report()
    user = pwd.getpwuid(os.getuid()).pw_name.encode()
    io_data = subprocess.check_output(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
    uuid = re.search(rb'"IOPlatformUUID"\s*=\s*"([0-9a-f-]+)"', io_data, re.I)[
        1
    ].lower()

    def privacy(data):
        return {
            "username_absent": user not in data,
            "personal_path_absent": b"/Users/" not in data,
            "hardware_uuid_absent": uuid not in data.lower()
            and uuid.replace(b"-", b"") not in data.lower(),
            "synthetic_secret_absent": b"L3-canary-" not in data,
        }

    def pids(pattern):
        p = subprocess.run(
            ["pgrep", "-f", pattern], stdout=subprocess.PIPE, check=False
        )
        if p.returncode not in (0, 1):
            raise ValueError("pgrep error")
        return {"returncode": p.returncode, "pids": [int(x) for x in p.stdout.split()]}

    cleanup = {
        "pgrep": {
            "helper": pids(r"^(.*/)?macos-vm-host-spike( |$)"),
            "rust_controller": pids(r"^(.*/)?control-spike( |$)"),
            "xpc": pids(r"^(.*/)?com[.]apple[.]Virtualization[.]VirtualMachine( |$)"),
            "gateway_driver": pids(
                r"^([^ ]*python[^ ]*|[^ ]*/Python) .*src/measure[.]py chain( |$)"
            ),
        },
        "ps_xpc_pids": sorted(xpcs()),
        "mock_socket_absent_before_removal": not (T / "mock.sock").exists(),
        "commands": [
            "ps -axo pid=,ppid=,rss=,comm=",
            "pgrep -f '^(.*/)?macos-vm-host-spike( |$)'",
            "pgrep -f '^(.*/)?control-spike( |$)'",
            "pgrep -f '^(.*/)?com[.]apple[.]Virtualization[.]VirtualMachine( |$)'",
            "git status --porcelain=v1 --untracked-files=all",
        ],
    }
    ids = set(
        result["experiments"]["E-L3-1"]["parallel_8"]["helper_pids"]
        + result["experiments"]["E-L3-1"]["parallel_8"]["xpc_pids"]
    )
    cleanup["eight_vm_pids_still_in_ps"] = sorted(ids.intersection(processes()))
    cleanup["all_processes_gone"] = (
        all(v["returncode"] == 1 for v in cleanup["pgrep"].values())
        and not cleanup["ps_xpc_pids"]
        and not cleanup["eight_vm_pids_still_in_ps"]
        and cleanup["mock_socket_absent_before_removal"]
    )
    if not cleanup["all_processes_gone"]:
        raise ValueError("process audit failed; scratch retained for diagnosis")
    assert all(privacy(json.dumps(result).encode()).values())
    result["cleanup"] = cleanup
    cleanup["scratch_allocated_kib_before_delete"] = int(
        stdout(["du", "-sk", str(T)]).split()[0]
    )
    shutil.rmtree(T)
    result_file = Path("results.json")
    result_file.write_text(json.dumps(result, indent=2) + "\n")
    cleanup["retained_entries"] = sorted(p.name for p in Path(".").iterdir())
    cleanup["only_requested_artifacts"] = cleanup["retained_entries"] == [
        "results.json",
        "src",
    ] and not any(
        p.suffix in {".deb", ".tgz", ".disk", ".gz", ".ext4", ".pyc"}
        for p in Path("src").rglob("*")
    )
    cleanup["retained_src_files"] = sorted(p.name for p in Path("src").iterdir())
    cleanup["tracked_clean_after"] = not stdout(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"]
    )
    cleanup["scratch_absent"] = not T.exists()
    result["all_five_pass"] = all(exp["pass"] for exp in result["experiments"].values())
    result["results_json_privacy"] = privacy(result_file.read_bytes())
    data = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode()
    assert all(privacy(data).values())
    result_file.write_bytes(data)
    assert all(privacy(result_file.read_bytes()).values())
    assert cleanup["tracked_clean_after"] and cleanup["only_requested_artifacts"]
    print(
        "five_pass",
        result["all_five_pass"],
        "cleanup",
        cleanup["only_requested_artifacts"],
        "privacy",
        all(result["results_json_privacy"].values()),
    )


if __name__ == "__main__":
    if __import__("sys").argv[1:] == ["--baseline"]:
        (T / "baseline.json").write_text(
            json.dumps(
                {
                    "tracked_clean": not stdout(
                        ["git", "status", "--porcelain=v1", "--untracked-files=all"]
                    ),
                    "xpc_count": len(xpcs()),
                }
            )
        )
    else:
        main()
