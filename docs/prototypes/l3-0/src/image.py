import gzip
import lzma
import re
import subprocess
import zlib
from pathlib import Path
from functools import lru_cache

T = Path("tmp")


@lru_cache(None)
def modbytes(p):
    b = p.read_bytes()
    if b[:6] == b"\xfd7zXZ\0":
        return lzma.decompress(b)
    if b[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.check_output(["zstd", "-dc", p])
    return b


def kernel_bytes(b):
    if b[56:60] == b"ARM\x64":
        return b
    for sig, inflate in [
        (b"\x1f\x8b\x08", lambda b: zlib.decompress(b, 31)),
        (b"\xfd7zXZ\0", lambda b: lzma.LZMADecompressor().decompress(b)),
        (
            b"\x28\xb5\x2f\xfd",
            lambda b: (
                subprocess.run(
                    ["zstd", "-dc"],
                    input=b,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                ).stdout
            ),
        ),
    ]:
        for m in re.finditer(re.escape(sig), b):
            try:
                image = inflate(b[m.start() :])
            except (ValueError, zlib.error, lzma.LZMAError):
                continue
            if image[56:60] == b"ARM\x64":
                return image
    raise ValueError("no uncompressed arm64 Linux Image header")


def pack(filename, files):
    with gzip.open(T / filename, "wb", compresslevel=2) as g:

        def emit(n, mode, data, ino, maj=0, minor=0):
            name = n.encode() + b"\0"
            fields = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, maj, minor, len(name), 0]
            head = b"070701" + b"".join(f"{f:08x}".encode() for f in fields) + name
            g.write(head + bytes(-len(head) % 4))
            g.write(data + bytes(-len(data) % 4))

        for ino, (name, (mode, data)) in enumerate(sorted(files.items()), 1):
            emit(
                name,
                mode,
                data,
                ino,
                5 if name == "dev/console" else 0,
                1 if name == "dev/console" else 0,
            )
        emit("TRAILER!!!", 0, b"", 0)


def main():
    kernel = next(T.glob("linux-image-*/boot/vmlinuz*"))
    image = kernel_bytes(kernel.read_bytes())
    (T / "Image").write_bytes(image)
    assert image[56:60] == b"ARM\x64"
    k = kernel.parent.parent
    mods = {
        p.name.split(".ko")[0].replace("-", "_"): p
        for p in k.rglob("*.ko*")
        if ".ko" in p.name
    }
    builtin = {
        s.split("/")[-1].split(".ko")[0].replace("-", "_")
        for s in next(k.rglob("modules.builtin")).read_text().splitlines()
    }
    info = {}

    def fill(full):
        files = {}
        order = []
        seen = set()

        def put(n, data, mode=0o100644):
            folders = n.split("/")[:-1]
            for i in range(len(folders)):
                files["/".join(folders[: i + 1])] = (0o40755, b"")
            files[n] = (mode, data)

        def module(name):
            name = name.replace("-", "_")
            if name in seen or name in builtin:
                return
            seen.add(name)
            b = modbytes(mods[name])
            match = re.search(rb"(?:^|\0)depends=([^\0]*)\0", b)
            if not match:
                raise ValueError(f"no module dependencies for {name}")
            for dep in filter(None, match[1].decode().split(",")):
                module(dep)
            path = "modules/" + name + ".ko"
            put(path, b)
            order.append("/" + path)

        for n in [
            "virtio_pci",
            "virtio_mmio",
            "virtio_console",
            "vmw_vsock_virtio_transport",
        ] + (["virtio_blk", "crc32c_generic", "ext4"] if full else []):
            module(n)
        for n in ["proc", "sys", "workspace", "tmp", "dev", "etc", "bin", "modules"]:
            put(n, b"", 0o40755)
        put("dev/console", b"", 0o20600)
        put("modules/order", ("\n".join(order) + "\n").encode())
        put(
            "bin/busybox", (T / "busybox-static/usr/bin/busybox").read_bytes(), 0o100755
        )
        put(
            "init",
            (T / "target/aarch64-unknown-linux-musl/release/guestd-spike").read_bytes(),
            0o100755,
        )
        put("etc/hostname", b"l3-guest\n")
        put("etc/resolv.conf", b"")
        if full:
            put("home/fixture", b"", 0o40755)
            put("etc/mock-ca.pem", (T / "cert.pem").read_bytes())
            put("etc/mke2fs.conf", (T / "e2fsprogs/etc/mke2fs.conf").read_bytes())
            libraries = {
                p.name: p
                for p in T.glob("*/usr/lib/aarch64-linux-gnu/*.so*")
                if p.is_file()
            }
            copied = set()

            def binary(name, p):
                if name in copied:
                    return
                copied.add(name)
                put(name, p.read_bytes(), 0o100755)
                header = subprocess.check_output(["objdump", "-p", p], text=True)
                for dep in re.findall(r"(?m)^\s*NEEDED\s+(\S+)", header):
                    binary("lib/" + dep, libraries[dep])

            for name in [
                "ld-linux-aarch64.so.1",
                "libstdc++.so.6",
                "libgcc_s.so.1",
                "librt.so.1",
                "libpthread.so.0",
                "libdl.so.2",
                "libm.so.6",
            ]:
                binary("lib/" + name, libraries[name])
            binary("bin/mke2fs", T / "e2fsprogs/usr/sbin/mke2fs")
            binary("bin/curl", T / "curl/usr/bin/curl")
        key = "initrd.gz" if full else "min.gz"
        pack(key, files)
        info[key] = {"modules": order, "bytes": (T / key).stat().st_size}

    fill(False)
    fill(True)
    import json
    import hashlib

    info["kernel"] = {
        "package": k.name,
        "uncompressed_arm64_magic": image[56:60].hex(),
        "bytes": len(image),
        "sha256": hashlib.sha256(image).hexdigest(),
    }
    (T / "images.json").write_text(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
