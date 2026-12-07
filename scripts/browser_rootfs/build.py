"""Construct a locked Debian browser filesystem inside the build container."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from fontTools import subset
from fontTools.ttLib import TTCollection, TTFont
from check_tools import verify_tools

EPOCH = 1735689600
MAX_IMAGE = 240 << 20
EMOJI = "😀😊🚀✅🎉🔒"
# The arm64 boot probe is sensitive to decompression cost. Keep its measured
# Zstandard profile separate from the existing amd64 XZ artifact profile.
COMPRESSION = {
    "arm64": {"codec": "zstd", "block_bytes": 1048576, "options": ["-Xcompression-level", "19"]},
    "amd64": {"codec": "xz", "block_bytes": 1048576, "options": []},
}


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def image_file(root, relative):
    path = root / relative.lstrip("/")
    for _ in range(40):
        if not path.is_symlink():
            return path.is_file()
        target = os.readlink(path)
        path = root / target.lstrip("/") if target.startswith("/") else path.parent / target
    raise RuntimeError("cyclic image symlink")


def gb2312_text():
    chars = []
    for first in range(0xA1, 0xF8):
        for second in range(0xA1, 0xFF):
            try:
                char = bytes((first, second)).decode("gb2312")
            except UnicodeDecodeError:
                continue
            if 0x4E00 <= ord(char) <= 0x9FFF:
                chars.append(char)
    assert len(chars) == 6763
    return "".join(chars)


def prune(root):
    # Retain each package's copyright so pruning does not lose licensing data.
    docs = root / "usr/share/doc"
    licenses = root / "usr/share/licenses/atomium-browser"
    licenses.mkdir(parents=True)
    for copyright_file in sorted(docs.glob("*/copyright")):
        if copyright_file.is_file():
            target = licenses / copyright_file.parent.name
            target.write_bytes(copyright_file.read_bytes())
    for relative in ("usr/share/doc", "usr/share/man", "usr/share/info", "usr/share/lintian",
                     "usr/share/bug", "var/lib/dpkg", "var/cache", "usr/share/locale",
                     "usr/lib/systemd", "etc/systemd", "etc/init.d", "usr/lib/udev",
                     "usr/bin", "usr/sbin", "usr/libexec", "etc/X11", "usr/share/icons",
                     "usr/share/backgrounds", "usr/share/themes"):
        path = root / relative
        if path.is_dir():
            shutil.rmtree(path)
    for path in root.rglob("*.pak"):
        if path.parent.name == "locales" and path.name not in ("en-US.pak", "zh-CN.pak", "zh-TW.pak"):
            path.unlink()


def fonts(root):
    text = gb2312_text()
    wanted = set(map(ord, text + "中文简体测试，。！？《》、；：你好世界"))
    directory = root / "usr/share/fonts/atomium"
    directory.mkdir(parents=True)
    coverage = {}
    for weight in ("Regular", "Bold"):
        source = root / f"usr/share/fonts/opentype/noto/NotoSansCJK-{weight}.ttc"
        collection = TTCollection(source, lazy=True)
        font = next(font for font in collection.fonts
                    if any("Noto Sans CJK SC" in name.toUnicode() for name in font["name"].names
                           if name.nameID in (1, 4, 6)))
        cmap = font.getBestCmap()
        missing = sorted(wanted - set(cmap))
        if missing:
            raise RuntimeError(f"SC {weight} misses {len(missing)} sample characters")
        options = subset.Options()
        options.recalc_timestamp = False
        sub = subset.Subsetter(options)
        sub.populate(unicodes=wanted | set(range(0x20, 0x100)))
        sub.subset(font)
        font.recalcTimestamp = False
        font["head"].modified = EPOCH + 2082844800
        output = directory / f"NotoSansSC-{weight}.otf"
        font.save(output)
        coverage[weight] = {"characters": len(wanted), "missing": 0, "sha256": sha(output)}
        collection.close()
    for path in (root / "usr/share/fonts/opentype/noto").glob("*.ttc"):
        path.unlink()
    emoji = root / "usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"
    font = TTFont(emoji, recalcTimestamp=False)
    wanted_emoji = set(map(ord, EMOJI))
    if wanted_emoji - set(font.getBestCmap()):
        raise RuntimeError("Emoji sample unsupported")
    options = subset.Options()
    options.recalc_timestamp = False
    sub = subset.Subsetter(options)
    sub.populate(unicodes=wanted_emoji | {0x20, 0xFE0F})
    sub.subset(font)
    font["head"].modified = EPOCH + 2082844800
    font.save(emoji)
    write(root / "etc/fonts/fonts.conf", '''<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig><dir>/usr/share/fonts</dir><cachedir>/usr/share/fontconfig/cache</cachedir><cachedir>/run/fontconfig</cachedir>
<alias><family>sans-serif</family><prefer><family>Noto Sans CJK SC</family><family>Liberation Sans</family><family>Noto Color Emoji</family></prefer></alias>
<alias><family>monospace</family><prefer><family>Liberation Mono</family><family>Noto Sans CJK SC</family></prefer></alias></fontconfig>
''')
    sample = "Atomium M0 中文字体测试 Regular / Bold 0123456789\n" + text + "\n" + EMOJI
    write(root / "opt/atomium/font-sample.txt", sample)
    html = (
        '<!doctype html><meta charset="utf-8"><style>'
        'body{font-family:"Noto Sans CJK SC";font-size:20px;overflow-wrap:anywhere}'
        '#bold{font-weight:700}#latin{font-family:"Liberation Sans"}'
        '#emoji{font-family:"Noto Color Emoji"}</style>'
        '<p id="regular">中文简体测试，你好世界。</p>'
        '<p id="bold">中文粗体测试，你好世界。</p>'
        '<p id="latin">Atomium M0 Latin 0123456789</p>'
        '<p id="emoji">' + EMOJI + '</p><p id="gb2312">' + text + '</p>'
    )
    write(root / "opt/atomium/font-sample.html", html)
    write(root / "opt/atomium/font-coverage.json", json.dumps({"gb2312_hanzi": len(text), "missing_count": 0, "weights": coverage, "emoji": EMOJI}, sort_keys=True))
    return {"sample_path": "/opt/atomium/font-sample.html", "sample_text_path": "/opt/atomium/font-sample.txt",
            "gb2312_hanzi": len(text), "emoji": EMOJI, "coverage": coverage,
            "total_bytes": sum(p.stat().st_size for p in (root / "usr/share/fonts").rglob("*") if p.is_file())}


def audit_elf(root, arch):
    expected = {"arm64": "AArch64", "amd64": "Advanced Micro Devices X86-64"}[arch]
    elf_files = []
    needed = set()
    interpreters = set()
    available = {p.name for p in (root / "usr/lib").rglob("*")
                 if (p.is_file() or p.is_symlink()) and image_file(root, str(p.relative_to(root)))}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open("rb") as source:
            if source.read(4) != b"\x7fELF":
                continue
        data = subprocess.check_output(["readelf", "-h", "-l", "-d", path], text=True)
        if not re.search(r"Machine:\s+" + re.escape(expected), data):
            raise RuntimeError(f"ELF architecture mismatch: {path.relative_to(root)}")
        needed.update(re.findall(r"Shared library: \[(.*?)\]", data))
        interpreters.update(re.findall(r"Requesting program interpreter: (.*?)\]", data))
        elf_files.append(str(path.relative_to(root)))
    missing = needed - available
    if missing or any(not image_file(root, p) for p in interpreters):
        raise RuntimeError(f"ELF dependency closure incomplete: {sorted(missing)}")
    return {"elf_count": len(elf_files), "needed_libraries": sorted(needed), "interpreters": sorted(interpreters)}


def build(out, arch, lock, round_number):
    with tempfile.TemporaryDirectory(prefix=f"rootfs-{round_number}-", dir=out) as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        for package in lock["packages"]:
            archive = out / "packages" / package["archive"]
            if sha(archive) != package["sha256"]:
                raise RuntimeError("package digest mismatch")
            subprocess.run(["dpkg-deb", "-x", archive, root], check=True)
        prune(root)
        font_report = fonts(root)
        for relative in ("proc", "sys", "dev", "dev/shm", "run", "run/browser-profile", "run/atomium/uploads",
                         "tmp", "workspace", "home/agent", "var/cache/fontconfig"):
            (root / relative).mkdir(parents=True, exist_ok=True)
        for name, target in (("lib", "usr/lib"), ("lib64", "usr/lib64"), ("bin", "usr/bin"), ("sbin", "usr/sbin")):
            path = root / name
            if not path.exists() and not path.is_symlink():
                path.symlink_to(target)
        write(root / "etc/passwd", "root:x:0:0:root:/:/bin/false\nagent:x:1000:1000:agent:/home/agent:/bin/false\n")
        write(root / "etc/group", "root:x:0:\nagent:x:1000:\n")
        write(root / "etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files dns\n")
        write(root / "etc/hosts", "127.0.0.1 localhost\n::1 localhost\n")
        write(root / "opt/atomium/seed-profile/First Run", "")
        write(root / "opt/atomium/seed-profile/Default/Preferences", '{"browser":{"check_default_browser":false},"credentials_enable_service":false,"profile":{"password_manager_enabled":false}}\n')
        # Debian's postinst normally assembles this bundle. Extraction executes no package code.
        certs = sorted((root / "usr/share/ca-certificates").rglob("*.crt"))
        write(root / "etc/ssl/certs/ca-certificates.crt", "".join(p.read_text() for p in certs))
        elf = audit_elf(root, arch)
        required = ("usr/lib/chromium/chromium", "usr/lib/chromium/icudtl.dat", "usr/lib/chromium/resources.pak")
        for relative in required:
            if not (root / relative).is_file():
                raise RuntimeError(f"missing Chromium runtime resource: {relative}")
        for path in root.rglob("*"):
            if not path.is_symlink():
                os.utime(path, (EPOCH, EPOCH))
        subprocess.run(["fc-cache", "--sysroot", root, "-r"], check=True, env={**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)})
        image = out / f"browser-rootfs-{round_number}-{root.name}.img"
        compression = COMPRESSION[arch]
        subprocess.run(["mksquashfs", root, image, "-noappend", "-all-root", "-no-xattrs", "-no-progress",
                        "-processors", "2", "-comp", compression["codec"],
                        "-b", str(compression["block_bytes"]), *compression["options"], "-mkfs-time", str(EPOCH),
                        "-all-time", str(EPOCH)], check=True, stdout=subprocess.DEVNULL)
        return image, font_report, elf


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("arm64", "amd64"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--lock", type=Path, required=True)
    args = parser.parse_args()
    lock = json.loads(args.lock.read_text())
    tool_lock = verify_tools(Path(__file__).with_name("tools-arm64.lock.json"))
    if lock["arch"] != args.arch:
        raise RuntimeError("lock architecture mismatch")
    results = [build(args.out, args.arch, lock, number) for number in (1, 2)]
    digests = [sha(result[0]) for result in results]
    if digests[0] != digests[1]:
        raise RuntimeError("two clean filesystem builds are not reproducible")
    if results[0][0].stat().st_size > MAX_IMAGE:
        raise RuntimeError("browser image exceeds 240 MiB")
    image = args.out / "browser-rootfs.img"
    results[0][0].replace(image)
    results[1][0].unlink()
    report = {"schema_version": 1, "arch": args.arch, "image": image.name, "sha256": digests[0],
              "size_bytes": image.stat().st_size, "size_limit_bytes": MAX_IMAGE,
              "source_date_epoch": EPOCH, "chromium_version": next(p["version"] for p in lock["packages"] if p["name"] == "chromium"),
              "packages": lock["packages"], "fonts": results[0][1], "elf": results[0][2],
              "compression": COMPRESSION[args.arch],
              "reproducible_sha256": digests, "tools": {"mksquashfs": subprocess.check_output(["mksquashfs", "-version"], text=True).splitlines()[0],
              "fonttools": __import__("fontTools").__version__}, "tool_lock": tool_lock,
              "tool_lock_sha256": sha(Path(__file__).with_name("tools-arm64.lock.json")),
              "size_pass": image.stat().st_size <= MAX_IMAGE}
    manifest = args.out / "manifest.json"
    temporary_manifest = manifest.with_suffix(".json.tmp")
    write(temporary_manifest, json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    temporary_manifest.replace(manifest)
    print(json.dumps({key: report[key] for key in ("arch", "sha256", "size_bytes", "chromium_version", "size_pass")}))


if __name__ == "__main__":
    main()
