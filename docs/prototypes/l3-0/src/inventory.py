import base64
import hashlib
import io
import struct
import zlib
import json
import re
import shutil
import subprocess
import tarfile
from concurrent.futures import ThreadPoolExecutor
from fetch import T, get


def registry(name, version):
    url = "https://registry.npmjs.org/" + name.replace("/", "%2f") + "/" + version
    return json.loads(
        subprocess.check_output(["curl", "-fsSL", "--max-time", "40", url])
    ), url


def package(name, version, exe):
    meta, url = registry(name, version)
    archive = T / (exe + ".tgz")
    get(meta["dist"]["tarball"], archive)
    algo, expected = meta["dist"]["integrity"].split("-", 1)
    assert (
        base64.b64encode(
            hashlib.file_digest(archive.open("rb"), algo).digest()
        ).decode()
        == expected
    )
    with tarfile.open(archive, "r:gz") as tf:
        m = next(i for i in tf if i.isfile() and i.name.split("/")[-1] == exe)
        output = T / (exe + ".disk")
        with output.open("wb") as f:
            shutil.copyfileobj(tf.extractfile(m), f)
        with output.open("ab") as f:
            f.write(bytes((-m.size) % 512))
        return dict(
            package=url,
            member=m.name,
            bytes=m.size,
            tarball=meta["dist"]["tarball"],
            verified_integrity=True,
        )


def elf_prefix(url):
    compressed = subprocess.check_output(
        [
            "curl",
            "--http1.1",
            "-fsSL",
            "--max-time",
            "45",
            "--range",
            "0-262143",
            "--max-filesize",
            "262144",
            url,
        ]
    )
    return parse_elf_prefix(compressed)


def parse_elf_prefix(compressed):
    prefix = zlib.decompressobj(31).decompress(compressed)
    with tarfile.open(fileobj=io.BytesIO(prefix), mode="r:") as tf:
        for entry in tf:
            if not entry.isfile() or entry.name.rsplit("/", 1)[-1] not in (
                "antigravity",
                "agy",
            ):
                continue
            b = prefix[entry.offset_data :]
            if b[:6] != b"\x7fELF\x02\x01":
                raise ValueError("expected little-endian ELF64")
            machine = struct.unpack_from("<H", b, 18)[0]
            offset = struct.unpack_from("<Q", b, 32)[0]
            stride, count = struct.unpack_from("<HH", b, 54)
            interpreter = None
            has_interp = False
            for n in range(count):
                ph = struct.unpack_from("<IIQQQQQQ", b, offset + stride * n)
                if ph[0] == 3:
                    has_interp = True
                    if ph[2] + ph[5] <= len(b):
                        interpreter = b[ph[2] : ph[2] + ph[5]].rstrip(b"\0").decode()
            return {
                "elf_machine": machine,
                "has_pt_interp": has_interp,
                "pt_interp_if_in_prefix": interpreter,
                "ld_linux_aarch64_reference": b"ld-linux-aarch64.so.1" in b,
                "glibc_version_references": sorted(
                    {v.decode() for v in re.findall(rb"GLIBC_[0-9]+(?:\.[0-9]+)+", b)}
                )[:8],
                "member": entry.name,
                "compressed_prefix_bytes": len(compressed),
            }
    raise ValueError("no agy ELF entry in archive prefix")


def main():
    h = T / "home"
    h.mkdir(exist_ok=True)
    env = dict(
        HOME=str(h.resolve()),
        PATH="/usr/bin:/bin",
        XDG_CONFIG_HOME=str(h.resolve()),
        DISABLE_AUTOUPDATER="1",
        AGY_CLI_DISABLE_AUTO_UPDATE="true",
    )
    versions = {
        k: subprocess.check_output(
            [shutil.which(k), "--version"],
            cwd=h,
            env=env,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        for k in ["codex", "claude", "agy"]
    }
    v = lambda tool: re.search(r"\d+\.\d+\.\d+", versions[tool])[0]
    inventory = {"host_versions": versions}
    for tool, scope in [
        ("codex", "@openai/codex"),
        ("claude", "@anthropic-ai/claude-code"),
    ]:
        meta, url = registry(scope, v(tool))
        inventory[tool] = {
            "manifest": url,
            "optional_arm64_linux_packages": {
                k: w
                for k, w in meta["optionalDependencies"].items()
                if "linux-arm64" in k
            },
        }
    archive_url = "https://api.github.com/repos/openai/codex/releases/tags/rust-v" + v(
        "codex"
    )
    assets = json.loads(subprocess.check_output(["curl", "-fsSL", archive_url]))
    inventory["codex"]["release"] = assets["html_url"]
    inventory["codex"]["arm64_linux_cli_assets"] = [
        a["name"]
        for a in assets["assets"]
        if a["name"].startswith("codex-aarch64-unknown-linux")
        and not a["name"].endswith((".sigstore", ".sha256"))
    ]
    script_url = "https://antigravity.google/cli/install.sh"
    script = subprocess.check_output(["curl", "-fsSL", script_url], text=True)
    base = re.search(r'^DOWNLOAD_BASE_URL="([^"]+)"', script, re.M)[1]
    inventory["agy"] = {"installer": script_url, "manifests": {}}
    for kind in ["linux_arm64", "linux_arm64_musl"]:
        url = f"{base}/manifests/{kind}.json"
        d = json.loads(subprocess.check_output(["curl", "-fsSL", url]))
        head = subprocess.check_output(
            ["curl", "-sSLI", "--max-time", "30", "-w", "%{http_code}", d["url"]],
            text=True,
        )
        inventory["agy"]["manifests"][kind] = {
            "manifest": url,
            "url": d["url"],
            "version": d["version"],
            "artifact_http_status": int(head[-3:]),
            "artifact_header": elf_prefix(d["url"]),
        }
    with ThreadPoolExecutor(2) as pool:
        jobs = {
            "claude": pool.submit(
                package, "@anthropic-ai/claude-code-linux-arm64", v("claude"), "claude"
            ),
            "codex": pool.submit(
                package, "@openai/codex", v("codex") + "-linux-arm64", "codex"
            ),
        }
        for tool, job in jobs.items():
            inventory[tool]["guest_binary"] = job.result()
    (T / "inventory.json").write_text(json.dumps(inventory, indent=2))


if __name__ == "__main__":
    main()
