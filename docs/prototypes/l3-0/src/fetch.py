from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import hashlib
import lzma
import subprocess
import re
from email.parser import Parser

T = Path("tmp")
T.mkdir(exist_ok=True)


def get(url, path, sha=None):
    import concurrent.futures

    if path.suffix in [".deb", ".tgz"] and (
        not sha
        or not path.exists()
        or hashlib.file_digest(path.open("rb"), "sha256").hexdigest() != sha
    ):
        headers = subprocess.check_output(
            ["curl", "-fsSLI", "--max-time", "45", url], text=True
        )
        sizes = re.findall(r"(?im)^content-length:\s*(\d+)", headers)
        if not sizes:
            headers = subprocess.check_output(
                [
                    "curl",
                    "--http1.1",
                    "-fsSL",
                    "--max-time",
                    "20",
                    "--range",
                    "0-0",
                    "-D",
                    "-",
                    "-o",
                    "/dev/null",
                    url,
                ],
                text=True,
            )
            sizes = re.findall(r"(?im)^content-range:\s*bytes 0-0/(\d+)", headers)
        if sizes:
            size = int(sizes[-1])
            start = path.stat().st_size if path.exists() else 0

            def piece(lo):
                hi = min(lo + 8 * 1024 * 1024, size) - 1
                part = path.with_suffix(path.suffix + "." + str(lo))
                subprocess.run(
                    [
                        "curl",
                        "--http1.1",
                        "-fsSL",
                        "--retry",
                        "2",
                        "--retry-all-errors",
                        "--max-time",
                        "300",
                        "--range",
                        f"{lo}-{hi}",
                        url,
                        "-o",
                        part,
                    ],
                    check=True,
                )
                if part.stat().st_size != hi - lo + 1:
                    raise ValueError(f"range length: {part.name}")
                return part

            with concurrent.futures.ThreadPoolExecutor(4) as ex, path.open("ab") as f:
                for part in ex.map(piece, range(start, size, 8 * 1024 * 1024)):
                    with part.open("rb") as source:
                        __import__("shutil").copyfileobj(source, f)
                    part.unlink()
            if path.stat().st_size != size:
                raise ValueError(f"size mismatch: {path.name}")
        else:
            subprocess.run(
                [
                    "curl",
                    "-fsSL",
                    "--retry",
                    "2",
                    "--max-time",
                    "1500",
                    "-C",
                    "-",
                    url,
                    "-o",
                    path,
                ],
                check=True,
            )
    elif not path.is_file():
        subprocess.run(
            ["curl", "-fsSL", "--retry", "2", "--max-time", "600", url, "-o", path],
            check=True,
        )
    if sha and hashlib.file_digest(path.open("rb"), "sha256").hexdigest() != sha:
        raise ValueError(f"checksum mismatch: {path.name}")


def main():
    base = "https://deb.debian.org/debian/"
    get(base + "dists/trixie/main/binary-arm64/Packages.xz", T / "Packages.xz")
    entries = {}
    for row in lzma.open(T / "Packages.xz", "rt").read().strip().split("\n\n"):
        if not row.startswith("Package: "):
            continue
        entries[row.splitlines()[0][9:]] = row

    def entry(name):
        return Parser().parsestr(entries[name])

    kernel = entry("linux-image-arm64")["Depends"].split()[0]
    names = [
        kernel,
        "busybox-static",
        "e2fsprogs",
        "libc6",
        "libext2fs2t64",
        "libcom-err2",
        "libuuid1",
        "libblkid1",
        "libss2",
        "openssl",
        "libssl3t64",
        "libzstd1",
        "zlib1g",
    ]
    # Only collect runtime libraries required by the actual Debian curl executable.
    pending = ["curl", "libstdc++6", "libgcc-s1"]
    while pending:
        n = pending.pop()
        if n in names:
            continue
        names.append(n)
        deps = entry(n).get("Depends", "")
        for dep in deps.split(","):
            pkg = dep.strip().split(" ")[0]
            if pkg.startswith("lib") and pkg in entries:
                pending.append(pkg)

    def fetch(name):
        e = entry(name)
        deb = T / (name + ".deb")
        if (dst_marker := T / (name + ".done")).is_file():
            return name + " " + e["Version"]
        get(base + e["Filename"], deb, e["SHA256"])
        dst = T / name
        dst.mkdir(exist_ok=True)
        # bsdtar understands Debian ar, including zstd-compressed data members.
        member = next(
            i
            for i in subprocess.check_output(["tar", "tf", deb], text=True).splitlines()
            if i.startswith("data.tar")
        )
        with subprocess.Popen(
            ["tar", "xOf", deb, member], stdout=subprocess.PIPE
        ) as ar:
            subprocess.run(["tar", "xf", "-", "-C", dst], stdin=ar.stdout, check=True)
            if ar.wait():
                raise RuntimeError("ar extraction")
        dst_marker.touch()
        return name + " " + e["Version"]

    if "--libs-only" in __import__("sys").argv:
        names = names[names.index("libgcc-s1") :]
    for v in ThreadPoolExecutor(6).map(fetch, names):
        print(v, flush=True)
    manifest = (
        Path(
            subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        )
        / "lib/rustlib/multirust-channel-manifest.toml"
    )
    import tomllib

    target = tomllib.loads(manifest.read_text())["pkg"]["rust-std"]["target"][
        "aarch64-unknown-linux-musl"
    ]
    get(target["xz_url"], T / "std.tar.xz", target["xz_hash"])
    subprocess.run(["tar", "xf", T / "std.tar.xz", "-C", T], check=True)


if __name__ == "__main__":
    main()
