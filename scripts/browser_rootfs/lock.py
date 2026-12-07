"""Record hashes from the authenticated APT indexes, then verify cached archives."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

arch = sys.argv[1]
if arch not in ("arm64", "amd64"):
    raise ValueError("unsupported Debian architecture")
base = Path("/output") / f"apt-{arch}"
packages = []
indexes = []
for path in sorted((base / "lists").glob("*_Packages*")):
    data = subprocess.check_output(["/usr/lib/apt/apt-helper", "cat-file", path]).decode()
    for block in data.split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(" "))
        if "Filename" in fields:
            fields["repository"] = "https://security.debian.org/debian-security/" if path.name.startswith("security.") else "https://deb.debian.org/debian/"
            indexes.append(fields)
for path in sorted((base / "archives").glob("*.deb")):
    output = subprocess.check_output(["dpkg-deb", "-f", path, "Package", "Version", "Architecture"], text=True)
    fields = dict(line.split(": ", 1) for line in output.splitlines())
    index = next(index for index in indexes if index.get("Package") == fields["Package"]
                 and index.get("Version") == fields["Version"] and index.get("Architecture") == fields["Architecture"])
    with path.open("rb") as archive:
        digest = hashlib.file_digest(archive, "sha256").hexdigest()
    if digest != index["SHA256"]:
        raise RuntimeError("archive hash differs from authenticated index")
    packages.append({"name": fields["Package"], "version": fields["Version"], "arch": fields["Architecture"], "archive": path.name,
                     "url": index["repository"] + index["Filename"], "sha256": digest, "size_bytes": path.stat().st_size})
out = Path("/output") / arch
(out / "packages").mkdir(parents=True, exist_ok=True)
for path in (base / "archives").glob("*.deb"):
    target = out / "packages" / path.name
    if not target.exists():
        target.hardlink_to(path)
lock = {"schema_version": 1, "arch": arch, "packages": sorted(packages, key=lambda package: package["name"])}
(out / "packages.lock.json").write_text(json.dumps(lock, sort_keys=True, indent=2) + "\n")
print(f"{arch}: {len(packages)} authenticated packages locked")
