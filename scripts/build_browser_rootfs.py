#!/usr/bin/env python3
"""Build two identical Chromium SquashFS images from the checked-in Debian lock."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import urllib.request

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / "browser_rootfs"
BUILDER = "atomium-browser-m0-tools:locked"


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            result.update(block)
    return result.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("arm64", "amd64"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    lock_path = TOOLS / f"packages-{args.arch}.lock.json"
    lock = json.loads(lock_path.read_text())
    out = args.out.resolve()
    packages = out / "packages"
    packages.mkdir(parents=True, exist_ok=True)
    for package in lock["packages"]:
        target = packages / package["archive"]
        if not target.exists():
            temporary = target.with_suffix(".download")
            with urllib.request.urlopen(package["url"], timeout=120) as source, temporary.open("wb") as dest:
                remaining = package["size_bytes"]
                while remaining:
                    chunk = source.read(min(1 << 20, remaining))
                    if not chunk:
                        raise RuntimeError(f"truncated package download for {package['name']}")
                    dest.write(chunk)
                    remaining -= len(chunk)
                if source.read(1):
                    raise RuntimeError(f"oversized package download for {package['name']}")
            if digest(temporary) != package["sha256"]:
                raise RuntimeError(f"download checksum rejected for {package['name']}")
            temporary.replace(target)
        if target.stat().st_size != package["size_bytes"] or digest(target) != package["sha256"]:
            raise RuntimeError(f"cached package checksum rejected for {package['name']}")
    subprocess.run(["docker", "build", "--platform", "linux/arm64", "-t", BUILDER, TOOLS], check=True)
    subprocess.run(["docker", "run", "--rm", "--platform", "linux/arm64", "--network", "none",
                    "--user", f"{os.getuid()}:{os.getgid()}",
                    "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=2g",
                    "-v", f"{TOOLS}:/build:ro", "-v", f"{out}:/output", BUILDER,
                    "--arch", args.arch, "--out", "/output", "--lock", f"/build/{lock_path.name}"], check=True)
    shutil.copyfile(lock_path, out / "packages.lock.json")
    manifest = json.loads((out / "manifest.json").read_text())
    print(json.dumps({key: manifest[key] for key in ("arch", "sha256", "size_bytes", "chromium_version", "size_pass")}))


if __name__ == "__main__":
    main()
