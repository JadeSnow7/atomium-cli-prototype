"""Build and boot the pinned, credential-free L3-1 acceptance image on a physical Mac.

Requires the aarch64-unknown-linux-musl Rust target, Apple SDK and a Swift build.
Run from the checkout root. An optional directory holds already downloaded .debs,
named by their Debian basename. All generated media live in a private temporary root.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[4]
TARGET = "aarch64-unknown-linux-musl"
KERNEL = "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65"
BASE = "https://deb.debian.org/debian/pool/main/"
PACKAGES = {
    "l/linux-signed-arm64/linux-image-6.12.117+deb13-arm64_6.12.117-1_arm64.deb": "73805585385c78e048e63fdfba66da36bab724c2cdebd96a3055a8a4f1ae287a",
    "b/busybox/busybox-static_1.37.0-6+b9_arm64.deb": "c833be48abfa16bc19c4966ec93e289ff1ce5d2f1476cad3a57bd105378cd15c",
    "e/e2fsprogs/e2fsprogs_1.47.2-3+b12_arm64.deb": "ebd315c483853fafe877e39c1f49bf725834d7af7249a98b727f2ef4fe01a5c4",
    "g/glibc/libc6_2.41-12+deb13u5_arm64.deb": "0966fc3da1a26cc57647c68b5736f791b6e7eb498173a7993f63b6c89b4ed4f5",
    "e/e2fsprogs/libcom-err2_1.47.2-3+b12_arm64.deb": "1acba7e14a17a3f4b8008454e1a75840a5cdff4259d3c1d369092d82089ea0d8",
    "e/e2fsprogs/libext2fs2t64_1.47.2-3+b12_arm64.deb": "303433a742ff98337ad93e58b7e92cef224a062f4cffcaf5f0e0cb657b732081",
    "e/e2fsprogs/libss2_1.47.2-3+b12_arm64.deb": "73d1474f43f34e02e7171ac32ca8e84899c1dea61da5b7e42065f8c37376f452",
    "u/util-linux/libblkid1_2.41.5-0+deb13u1_arm64.deb": "d7d122b4c7a0a8ae6135a1687c9c4ce80a88f9e498c01998f634dd32caab9016",
    "u/util-linux/libuuid1_2.41.5-0+deb13u1_arm64.deb": "448ad6b190184dbff24508ef2eda88bd737a5ffc0f9750eb779fcf9885292bea",
}


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def extract(root, cache):
    fixture = root / "packages"
    fixture.mkdir()
    for url, expected in PACKAGES.items():
        name = Path(url).name
        deb = cache / name if cache else root / name
        if not cache:
            subprocess.run(["curl", "-fsSL", "--max-time", "1200", BASE + url, "-o", deb], check=True)
        if sha(deb) != expected:
            raise ValueError("Debian package digest mismatch")
        dest = fixture / name.split("_")[0]
        dest.mkdir()
        tar = next(m for m in subprocess.check_output(["tar", "tf", deb], text=True).splitlines()
                   if m.startswith("data.tar"))
        with subprocess.Popen(["tar", "xOf", deb, tar], stdout=subprocess.PIPE) as archive:
            subprocess.run(["tar", "xf", "-", "-C", dest], stdin=archive.stdout, check=True)
            if archive.wait():
                raise RuntimeError("Debian archive extraction failed")
    return fixture


def make_image(root, fixture, guestd, browser=False):
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(REPO / "docs/prototypes/l3-0/src"))
    import image

    image.T = root
    kernel = next(fixture.glob("linux-image-*/boot/vmlinuz*"))
    (root / "Image").write_bytes(image.kernel_bytes(kernel.read_bytes()))
    if sha(root / "Image") != KERNEL:
        raise ValueError("unexpected Linux Image")
    package = kernel.parent.parent
    modules = {p.name.split(".ko")[0].replace("-", "_"): p for p in package.rglob("*.ko*")}
    builtins = {Path(s).name.split(".ko")[0].replace("-", "_") for s in
                next(package.rglob("modules.builtin")).read_text().splitlines()}
    files = {dirname: (0o40755, b"") for dirname in
             ["proc", "sys", "dev", "run", "tmp", "home", "workspace", "etc", "bin", "modules", "lib"]}
    if browser:
        files["usr"] = (0o40755,b"")
        files["opt"] = (0o40755,b"")
        files["opt/browser"] = (0o40755,b"")
    order = []

    def module(name):
        name = name.replace("-", "_")
        path = "modules/" + name + ".ko"
        if name in builtins or path in files:
            return
        data = image.modbytes(modules[name])
        dependencies = re.search(rb"(?:^|\0)depends=([^\0]*)\0", data)
        for dep in filter(None, dependencies[1].decode().split(",")):
            module(dep)
        files[path] = (0o100644, data)
        order.append("/" + path)

    for name in ["virtio_pci", "virtio_mmio", "virtio_console", "vmw_vsock_virtio_transport",
                 "virtio_blk", "virtio_rng", "crc32c_generic", "ext4"]:
        module(name)
    if browser:
        module("squashfs")
    files["modules/order"] = (0o100644, ("\n".join(order) + "\n").encode())
    files["dev/console"] = (0o20600, b"")
    files["etc/hostname"] = (0o100644, b"atomium-guest\n")
    files["etc/resolv.conf"] = (0o100644, b"")
    files["etc/mke2fs.conf"] = (0o100644, (fixture / "e2fsprogs/etc/mke2fs.conf").read_bytes())
    files["init"] = (0o100755, guestd.read_bytes())
    files["bin/busybox"] = (0o100755, (fixture / "busybox-static/usr/bin/busybox").read_bytes())
    libraries = {p.name: p for p in fixture.glob("*/usr/lib/aarch64-linux-gnu/*.so*") if p.is_file()}

    def binary(name, path):
        if name in files:
            return
        files[name] = (0o100755, path.read_bytes())
        headers = subprocess.check_output(["objdump", "-p", path], text=True)
        for dep in re.findall(r"(?m)^\s*NEEDED\s+(\S+)", headers):
            binary("lib/" + dep, libraries[dep])

    binary("lib/ld-linux-aarch64.so.1", libraries["ld-linux-aarch64.so.1"])
    binary("bin/mke2fs", fixture / "e2fsprogs/usr/sbin/mke2fs")
    image.pack("initrd.gz", files)
    ramdisk = root / "initrd.gz"
    ramdisk.write_bytes(gzip.compress(gzip.decompress(ramdisk.read_bytes()), compresslevel=2, mtime=0))
    return sha(ramdisk)


def build_linux(env, root):
    flags = ["--release", "--target", TARGET, "--locked", "--message-format=json"]
    def artifacts(args):
        result = subprocess.check_output(["cargo", *args, *flags], cwd=REPO, env=env, text=True)
        return {a["target"]["name"]: Path(a["executable"]) for line in result.splitlines()
                if (a := json.loads(line)).get("executable")}

    binary = artifacts(["build", "-p", "atomium-guestd"])["atomium-guestd"]
    tests = artifacts(["test", "--lib", "--no-run", "-p", "atomium-guestd", "-p", "atomium-vm-proto"])
    test_dir = root / "linux-tests"
    test_dir.mkdir()
    for name, path in tests.items():
        executable = test_dir / name
        shutil.copyfile(path, executable)
        executable.chmod(0o700)
    probe = artifacts(["build", "-p", "atomium-guestd", "--example", "l3_acceptance"])["l3_acceptance"]
    tools = root / "tools-tree" / "bin"
    tools.mkdir(parents=True)
    shutil.copy(probe, tools / "l3-acceptance")
    return binary


def verify_offline_cli(env, manifest):
    build = subprocess.check_output(["cargo", "build", "--locked", "-p", "atomium-cli", "--bin", "atomium-cli", "--message-format=json"],
                                    cwd=REPO, env=env, text=True)
    executables = [a["executable"] for line in build.splitlines()
                   if (a := json.loads(line)).get("executable")
                   and a["target"]["name"] == "atomium-cli" and a["target"]["kind"] == ["bin"]]
    if len(executables) != 1:
        raise RuntimeError("expected exactly one atomium-cli binary artifact")
    (cli,) = executables
    wrong = manifest.with_name("wrong-pin.json")
    pins = json.loads(manifest.read_text())
    pins["guestd"] = "0" * 64
    wrong.write_text(json.dumps(pins))
    for path, valid in [(manifest, True), (wrong, False)]:
        for name in ("doctor", "probe"):
            out = manifest.parent / f"offline-{name}-{valid}"
            result = subprocess.run([cli, name, "--emit-evidence", out], env=dict(env, ATOMIUM_L3_MANIFEST=str(path)),
                                    capture_output=True, timeout=30)
            caps = json.loads((out / "capabilities.json").read_text())
            rows = json.loads((out / "evidence.json").read_text())
            if (result.returncode != (0 if valid else 2) or caps["backend"] != "l3-linux-vm-offline-canary"
                    or caps["file_isolation"] != "unverified" or len(rows) != 1 or rows[0]["mandatory"]
                    or rows[0]["passed"] != valid or "offline_canary" not in rows[0]["detail"]):
                raise RuntimeError("offline CLI evidence mismatch")
            if name == "probe" and json.loads(result.stdout)["evidence"] != rows:
                raise RuntimeError("offline CLI result differs from emitted evidence")
    print("offline CLI doctor/probe valid and tampered pin controls passed", flush=True)


def verify_daemon_admission(env, manifest, canary):
    build = subprocess.check_output(
        ["cargo", "build", "--locked", "-p", "atomiumd", "--bin", "atomiumd", "--message-format=json"],
        cwd=REPO, env=env, text=True,
    )
    executables = [a["executable"] for line in build.splitlines()
                   if (a := json.loads(line)).get("executable")
                   and a["target"]["name"] == "atomiumd" and a["target"]["kind"] == ["bin"]
                   and not a["profile"]["test"]]
    if len(executables) != 1:
        raise RuntimeError("expected exactly one normal atomiumd binary artifact")

    def rpc(path, method, params=None, timeout=10):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(timeout)
            stream.connect(str(path))
            stream.sendall(json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params or {})).encode() + b"\n")
            with stream.makefile("rb") as reader:
                frame = reader.readline(1 << 20)
            if not frame.endswith(b"\n"):
                raise RuntimeError("incomplete or oversized daemon RPC response")
            reply = json.loads(frame)
            if reply.get("jsonrpc") != "2.0" or reply.get("id") != 1 or "error" in reply or "result" not in reply:
                raise RuntimeError("daemon admission RPC rejected")
            return reply["result"]

    def status(matrix, name):
        return next(item["status"] for item in matrix["items"] if item["item_id"] == name)

    with tempfile.TemporaryDirectory(prefix="normal-daemon-", dir=manifest.parent) as files, \
            tempfile.TemporaryDirectory(prefix="l3-5-sock-", dir="/tmp") as sockets:
        root = Path(files)
        path = Path(sockets) / "control.sock"
        clean_env = {key: value for key, value in env.items() if not key.startswith("ATOMIUM_")}
        clean_env.update(ATOMIUM_SOCKET=str(path), ATOMIUM_DB=str(root / "state.sqlite"),
                         ATOMIUM_VAULT_DIR=str(root / "vault"), ATOMIUM_RUNS_DIR=str(root / "runs"),
                         ATOMIUM_BROKER_DIR=str(root / "broker"), ATOMIUM_L3_MANIFEST=str(manifest), RUST_LOG="info")
        started = time.monotonic()
        with (root / "daemon.log").open("wb") as log:
            process = subprocess.Popen(executables, cwd=REPO, env=clean_env,
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            try:
                while not path.exists():
                    if process.poll() is not None or time.monotonic() - started >= 30:
                        raise RuntimeError("normal daemon failed to bind")
                    time.sleep(.1)
                # The in-memory marker detects accidental raw control-request logging.
                caps = rpc(path, "daemon.capabilities", {"canary": canary.decode("ascii")})
                if caps["backend"]["file_isolation"] != "unverified" or status(rpc(path, "privacy.matrix"), "host_files") != "unverified":
                    raise RuntimeError("normal daemon admitted before startup probes")
                while caps.get("probe_cache") is None:
                    if process.poll() is not None or time.monotonic() - started >= 275:
                        raise RuntimeError("normal daemon startup probes timed out")
                    time.sleep(1)
                    caps = rpc(path, "daemon.capabilities")
                if (not caps["probe_cache"]["all_mandatory_passed"]
                        or any(caps["backend"][name] != "enforced" for name in ("file_isolation", "egress_enforcement"))):
                    raise RuntimeError("normal daemon failed twelve mandatory probes")
                matrix = rpc(path, "privacy.matrix")
                if status(matrix, "host_files") != "enforced" or status(matrix, "tcc") != "unverified":
                    raise RuntimeError("normal daemon privacy matrix mismatch")
                subset = rpc(path, "privacy.probe", {"probe_ids": ["P05"]}, timeout=260)
                if (not subset["all_mandatory_passed"] or len(subset["evidence"]) != 1
                        or subset["evidence"][0]["probe_id"] != "P05" or not subset["evidence"][0]["passed"]):
                    raise RuntimeError("normal daemon local HTTPS probe failed")
                if list((root / "runs").glob("l3-*")):
                    raise RuntimeError("normal daemon left probe media")
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
                    raise RuntimeError("normal daemon termination timed out") from None
                log.flush()
                output = (root / "daemon.log").read_bytes()
                if any(value in output for value in (canary, os.fsencode(Path.home()), os.fsencode(Path.home().name))):
                    raise RuntimeError("private material found in normal daemon output")
        print(f"normal daemon startup P01..P12, matrix transition, local HTTPS and log checks passed elapsed_ms={int(1000 * (time.monotonic() - started))}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--browser-m0", action="store_true", help="run ten real Chromium sandbox and memory measurements")
    mode.add_argument("--browser-m0-smoke", action="store_true", help="run one diagnostic browser round without a P95 claim")
    parser.add_argument("--browser-rootfs", type=Path)
    mode.add_argument("--lifecycle", action="store_true", help="run the daemon lifecycle acceptance suite")
    mode.add_argument("--admission", action="store_true", help="require twelve live passes before the multi-session RPC acceptance")
    mode.add_argument("--live-probes", action="store_true", help="measure daemon probes with the signed isolated fixture")
    parser.add_argument("--fixture-parent", type=Path, default=Path("/tmp"),
                        help="private fixture volume with room for the eight logical disk reservations")
    parser.add_argument("cache", type=Path, nargs="?")
    args = parser.parse_args()
    browser_smoke=args.browser_m0_smoke
    args.browser_m0=args.browser_m0 or browser_smoke
    cache = args.cache.resolve() if args.cache else None
    browser_manifest = None
    if args.browser_m0:
        if not args.browser_rootfs:
            parser.error("--browser-m0 requires --browser-rootfs")
        args.browser_rootfs = args.browser_rootfs.resolve()
        browser_manifest = json.loads(args.browser_rootfs.with_name("manifest.json").read_text())
        if platform.system() != "Darwin" or platform.machine() != "arm64":
            raise ValueError("browser M0 live measurements require an Apple Silicon Mac")
        if browser_manifest["arch"] != "arm64" or browser_manifest["sha256"] != sha(args.browser_rootfs):
            raise ValueError("browser image architecture or digest mismatch")
    env = dict(os.environ, TMPDIR="/tmp")
    env.setdefault("CARGO_BUILD_JOBS", "2")
    env.setdefault("RUST_TEST_THREADS", "1")
    env.pop("ATOMIUM_BROKER_DIR", None)
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], env=env, text=True).strip())
    env.setdefault("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER",
                   str(sysroot / "lib/rustlib/aarch64-apple-darwin/bin/rust-lld"))
    env.setdefault("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
                   f"--remap-path-prefix={Path.home()}=/build")
    with tempfile.TemporaryDirectory(prefix="l3-1-verify-", dir=args.fixture_parent) as tmp:
        root = Path(tmp).resolve()
        guestd = build_linux(env, root)
        initrd = make_image(root, extract(root, cache), guestd, browser=args.browser_m0)
        helper_dir = REPO / "native-helpers/macos-vm-host"
        if args.lifecycle or args.live_probes or args.admission or args.browser_m0:
            configuration = ["--configuration", "release"] if args.browser_m0 else []
            subprocess.run(["swift", "build", *configuration, "--disable-sandbox", "--package-path", helper_dir],
                           env=env, check=True)
        configuration = ["--configuration", "release"] if args.browser_m0 else []
        bin_dir = subprocess.check_output(["swift", "build", *configuration, "--disable-sandbox", "--package-path",
                                           helper_dir, "--show-bin-path"], env=env, text=True).strip()
        helper = root / "atomium-vm-host"
        shutil.copyfile(Path(bin_dir) / helper.name, helper)
        helper.chmod(0o700)
        subprocess.run(["codesign", "-s", "-", "--entitlements", helper_dir / "entitlements.plist",
                        "--force", helper], check=True)
        subprocess.run(["codesign", "--verify", "--strict", helper], check=True)
        subprocess.run(["codesign", "-d", "--entitlements", "-", helper], check=True)
        print("kernel", KERNEL, "initrd", initrd, "guestd", sha(guestd), "helper", sha(helper), flush=True)
        if args.browser_m0:
            input_rejections = root / "browser-input-rejections"
            input_rejections.mkdir()
            bad_image = input_rejections / "browser-rootfs.img"
            bad_image.write_bytes(b"synthetic browser boundary fixture")
            for invalid in ({"arch": "amd64", "sha256": sha(bad_image)}, {"arch": "arm64", "sha256": "00" * 32}):
                bad_image.with_name("manifest.json").write_text(json.dumps(invalid))
                refused = subprocess.run([sys.executable, __file__, "--browser-m0", "--browser-rootfs", str(bad_image)], cwd=REPO,
                                         env=env, capture_output=True, text=True, timeout=10)
                if refused.returncode == 0 or "browser image architecture or digest mismatch" not in refused.stderr:
                    raise RuntimeError("browser image boundary refusal missing")
            report = root / "runtime-report.json"
            env.update(L3_FIXTURE=str(root), L3_HELPER=str(helper), L3_KERNEL_SHA256=KERNEL, L3_INITRD_SHA256=initrd,
                       L3_BROWSER_ROOTFS=str(args.browser_rootfs), L3_BROWSER_SHA256=browser_manifest["sha256"],
                       L3_BROWSER_REPORT=str(report), L3_HELPER_SHA256=sha(helper),
                       L3_OS_BUILD=subprocess.check_output(["sw_vers", "-buildVersion"], text=True).strip(),
                       L3_SOURCE_COMMIT=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
                       L3_SOURCE_DIRTY=str(bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=REPO))).lower())
            rejection = subprocess.run(["cargo", "test", "--release", "--locked", "-p", "atomium-vm-proto", "--test", "macos_live", "browser_m0_rejects_untrusted_media_and_profiles", "--", "--exact", "--ignored", "--nocapture"], cwd=REPO, env=env, timeout=300)
            rejection_report = root / "browser-rejections.json"
            if rejection.returncode or not rejection_report.exists() or json.loads(rejection_report.read_text())["passed"] != 6:
                raise RuntimeError("browser M0 refusal checks failed")
            result = subprocess.run(["cargo", "test", "--release", "--locked", "-p", "atomium-vm-proto", "--test", "macos_live",
                                     "browser_m0_smoke" if browser_smoke else "browser_m0_cold_start_and_sandbox", "--", "--exact", "--ignored", "--nocapture"],
                                    cwd=REPO, env=env, timeout=1200)
            if not report.exists():
                raise RuntimeError("fresh browser runtime report missing")
            measurements = json.loads(report.read_text())
            measurements["media_rejections"] = json.loads(rejection_report.read_text())
            measurements["input_rejections"] = {"architecture_mismatch": True, "digest_mismatch": True}
            report.write_text(json.dumps(measurements, indent=2) + "\n")
            destination = args.browser_rootfs.with_name("runtime-report.json")
            temporary = destination.with_suffix(".json.tmp")
            temporary.write_bytes(report.read_bytes())
            temporary.replace(destination)
            for encoded in report.parent.glob("font-round-*.png.base64"):
                png = args.browser_rootfs.parent / encoded.with_suffix("").name
                png.write_bytes(base64.b64decode(encoded.read_bytes(), validate=True))
            expected_thresholds = {
                "cold_start_p95_ms_max": 2200.0,
                "chromium_pss_kib_max": 450 * 1024,
                "idle_rss_kib_max": 900 * 1024,
                "host_pressure_level_required": 1,
            }
            thresholds_ok = browser_smoke or (
                measurements.get("thresholds_verified") is True
                and measurements.get("host_pressure_healthy") is True
                and measurements.get("thresholds") == expected_thresholds
            )
            if (result.returncode or measurements["sample_count"] != (1 if browser_smoke else 10)
                    or measurements["kind"] != ("smoke" if browser_smoke else "full")
                    or not thresholds_ok or not measurements["pass"]):
                raise RuntimeError("browser M0 measured acceptance failed; see runtime-report.json")
            return
        if args.lifecycle or args.live_probes or args.admission:
            shutil.copyfile(guestd, root / "guestd")
            manifest = root / "manifest.json"
            tools = root / "tools.img"
            with tools.open("xb") as disk:
                disk.truncate(8 << 20)
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", root / "tools-tree", tools],
                           env=env, check=True)
            manifest.write_text(json.dumps(dict(kernel=KERNEL, initrd=initrd, guestd=sha(guestd),
                                                helper=sha(helper), tools=sha(tools))))
            if args.live_probes:
                verify_offline_cli(env, manifest)
            env.update(L3_MANIFEST=str(manifest), L3_TEST_STDIN="1")
            canary = os.urandom(24).hex().encode()
            sha_profile = [] if args.live_probes else ["--config", "profile.test.package.sha2.opt-level=3"]
            build = subprocess.check_output(
                ["cargo", *sha_profile, "test", "--locked", "-p", "atomiumd", "--lib", "--no-run",
                 "--message-format=json"], env=env, cwd=REPO, text=True,
            )
            (executable,) = [a["executable"] for line in build.splitlines()
                             if (a := json.loads(line)).get("executable")
                             and a["target"]["name"] == "atomiumd" and a["profile"]["test"]]
            # A timeout must reap the actual test parent so its helpers observe parent death.
            test_filter = ("l3_tests::physical_probe_releases_its_slot_before_business_admission"
                           if args.live_probes else "l3_tests::signed_l3_admission_and_multi_session_rpc" if args.admission else "l3_tests::physical_")
            result = subprocess.run(
                [executable, test_filter, "--ignored", "--test-threads=1", "--nocapture"],
                cwd=REPO, env=env, input=canary + b"\n", capture_output=True, timeout=600,
            )
            forbidden = [canary, os.fsencode(Path.home()), os.fsencode(Path.home().name)]
            if any(value in stream for value in forbidden for stream in (result.stdout, result.stderr)):
                raise RuntimeError("private material found in lifecycle test output")
            if args.lifecycle and result.returncode == 0 and b"physical_lifecycle_log_capture" not in result.stderr:
                raise RuntimeError("lifecycle log capture missing")
            for line in result.stdout.splitlines() + result.stderr.splitlines():
                if line.startswith((b"test l3_tests::", b"test result:", b"eight physical VMs,", b"retained source disk sha256=", b"live P")):
                    print(line.decode(errors="replace"))
            if result.returncode:
                for line in result.stderr.splitlines():
                    if b" panicked at crates/" in line:
                        print(line.decode(errors="replace"))
                raise RuntimeError(f"physical lifecycle suite exited {result.returncode}")
            if args.admission:
                verify_daemon_admission(env, manifest, canary)
            return
        env.update(L3_FIXTURE=str(root), L3_HELPER=str(helper), L3_KERNEL_SHA256=KERNEL, L3_INITRD_SHA256=initrd)
        subprocess.run(["cargo", "test", "--locked", "-p", "atomium-vm-proto", "--test", "macos_live",
                        "--", "--ignored", "--nocapture"], cwd=REPO, env=env, check=True, timeout=180)


if __name__ == "__main__":
    main()
