"""Install the exact tool dependency delta over the digest-pinned base image."""
import hashlib
import json
from pathlib import Path
import subprocess

lock = json.loads(Path("/tmp/tools-arm64.lock.json").read_text())
packages = [package["name"] + "=" + package["version"] for package in lock["packages"]]
subprocess.run(["apt-get", "update", "-qq"], check=True)
subprocess.run(["apt-get", "install", "--download-only", "-y", "--no-install-recommends", *packages], check=True)
expected = {(package["name"].split(":")[0], package["version"]): package["sha256"] for package in lock["packages"]}
seen = set()
for path in sorted(Path("/var/cache/apt/archives").glob("*.deb")):
    fields = subprocess.check_output(["dpkg-deb", "-f", path, "Package", "Version"], text=True)
    fields = dict(line.split(": ", 1) for line in fields.splitlines())
    key = (fields["Package"], fields["Version"])
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if expected.get(key) != digest:
        raise RuntimeError("tool package checksum differs from the committed lock")
    seen.add(key)
if seen != set(expected):
    raise RuntimeError("tool package download set is incomplete")
subprocess.run(["apt-get", "install", "--no-download", "-y", "--no-install-recommends", *packages], check=True)
