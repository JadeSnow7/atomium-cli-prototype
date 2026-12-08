"""Reject build-tool drift against the pinned base and Debian dependency lock."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def verify_tools(lock_path):
    lock = json.loads(lock_path.read_text())
    installed = dict(line.split("\t", 1) for line in subprocess.check_output(["dpkg-query", "-W"], text=True).splitlines())
    for package in lock["packages"]:
        if installed.get(package["name"]) != package["version"]:
            raise RuntimeError(f"build-tool package version drift: {package['name']}")
    for name, expected in lock["files"].items():
        with Path(name).open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if digest != expected:
            raise RuntimeError(f"build-tool file checksum drift: {name}")
    return lock


if __name__ == "__main__":
    verify_tools(Path(sys.argv[1]))
