#!/usr/bin/env python3
"""Post-process MyGo's Linux packages to include the Dolphin Purpose plugin.

MyGo's packager only knows about the app executable and resources.  This
script adds the prebuilt `miclip_purpose.so` to the amd64 tar.gz, .deb, .rpm
and PKGBUILD outputs in build/linux-amd64.  Run scripts/build-dolphin-plugin.sh
first.  Other architectures are left untouched when no plugin exists for them.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
VERSION = json.loads((ROOT / "mygo.json").read_text())["version"]

POSTINST = """#!/bin/sh
set -e
PLUGIN=/usr/lib/miclip/miclip_purpose.so
for d in \\
  /usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/purpose \\
  /usr/lib/aarch64-linux-gnu/qt6/plugins/kf6/purpose \\
  /usr/lib/qt6/plugins/kf6/purpose \\
  /usr/lib64/qt6/plugins/kf6/purpose; do
    if [ -d "$d" ] && [ -f "$PLUGIN" ]; then
        ln -sf "$PLUGIN" "$d/miclip_purpose.so" || true
    fi
done
exit 0
"""

PRERM = """#!/bin/sh
set -e
for d in \\
  /usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/purpose \\
  /usr/lib/aarch64-linux-gnu/qt6/plugins/kf6/purpose \\
  /usr/lib/qt6/plugins/kf6/purpose \\
  /usr/lib64/qt6/plugins/kf6/purpose; do
    if [ -L "$d/miclip_purpose.so" ]; then
        rm -f "$d/miclip_purpose.so" || true
    fi
done
exit 0
"""

POSTRM = """#!/bin/sh
set -e
for d in \\
  /usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/purpose \\
  /usr/lib/aarch64-linux-gnu/qt6/plugins/kf6/purpose \\
  /usr/lib/qt6/plugins/kf6/purpose \\
  /usr/lib64/qt6/plugins/kf6/purpose; do
    if [ -L "$d/miclip_purpose.so" ]; then
        rm -f "$d/miclip_purpose.so" || true
    fi
done
exit 0
"""


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mtime = int(time.time())
    tf.addfile(info, io.BytesIO(data))


def add_tar_dir(tf: tarfile.TarFile, name: str) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    info.mode = 0o755
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mtime = int(time.time())
    tf.addfile(info)


def rewrite_tar(tar_path: Path, plugin: Path, extra: list[Path]) -> None:
    tmp = tar_path.with_name(tar_path.name + ".tmp")
    with tarfile.open(tar_path, "r:gz") as src, tarfile.open(tmp, "w:gz") as dst:
        for info in src.getmembers():
            if info.name in ("miclip_purpose.so",) or info.name in {p.name for p in extra}:
                continue
            data = src.extractfile(info) if info.isfile() else None
            dst.addfile(info, data)
        add_tar_bytes(dst, "miclip_purpose.so", plugin.read_bytes(), 0o755)
        for path in extra:
            if path.exists():
                add_tar_bytes(dst, path.name, path.read_bytes(), 0o644)
    os.replace(tmp, tar_path)


def parse_ar(data: bytes) -> list[tuple[str, bytes]]:
    assert data.startswith(b"!<arch>\n"), "not an ar archive"
    out: list[tuple[str, bytes]] = []
    pos = 8
    while pos < len(data):
        header = data[pos : pos + 60]
        size = int(header[48:58].decode().strip())
        name = header[:16].decode().strip()
        body = data[pos + 60 : pos + 60 + size]
        out.append((name, body))
        pos += 60 + size + (size & 1)
    return out


def write_ar(entries: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(b"!<arch>\n")
    for name, body in entries:
        header = (
            f"{name:<16}{int(time.time()):<12}{0:<6}{0:<6}{0o100644:<8o}"
            f"{len(body):<10}`\n"
        ).encode()
        assert len(header) == 60, header
        out.extend(header)
        out.extend(body)
        if len(body) & 1:
            out.append(ord("\n"))
    return bytes(out)


def rewrite_deb(deb_path: Path, plugin: Path) -> None:
    entries = dict(parse_ar(deb_path.read_bytes()))
    control = entries["control.tar.gz"]
    data = entries["data.tar.gz"]

    # Add plugin under /usr/lib/miclip and maintainer scripts to control.
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        (tdir / "control.tar.gz").write_bytes(control)
        (tdir / "data.tar.gz").write_bytes(data)
        with tarfile.open(tdir / "control.tar.gz", "r:gz") as src:
            cmembers = {m.name: (m, src.extractfile(m).read() if m.isfile() else None) for m in src.getmembers()}
        with tarfile.open(tdir / "control.tar.gz", "w:gz") as dst:
            for name, (info, body) in cmembers.items():
                if name in ("./postinst", "./prerm", "./postrm"):
                    continue
                if name == "./md5sums" and body is not None:
                    stamp = hashlib.md5(plugin.read_bytes()).hexdigest()
                    license_path = ROOT / "LICENSE"
                    license_stamp = hashlib.md5(license_path.read_bytes()).hexdigest()
                    body = body.rstrip(b"\n") + f"\n{stamp}  usr/lib/miclip/miclip_purpose.so\n{license_stamp}  usr/share/licenses/miclip/LICENSE\n".encode()
                    info = tarfile.TarInfo(info.name)
                    info.mode, info.uid, info.gid, info.uname, info.gname, info.mtime = 0o644, 0, 0, "root", "root", int(time.time())
                    info.size = len(body)
                dst.addfile(info, io.BytesIO(body) if body is not None else None)
            add_tar_bytes(dst, "./postinst", POSTINST.encode(), 0o755)
            add_tar_bytes(dst, "./prerm", PRERM.encode(), 0o755)
            add_tar_bytes(dst, "./postrm", POSTRM.encode(), 0o755)

        with tarfile.open(tdir / "data.tar.gz", "r:gz") as src:
            members = [(m, src.extractfile(m).read() if m.isfile() else None) for m in src.getmembers()]
        existing = {m.name for m, _ in members}
        with tarfile.open(tdir / "data.tar.gz", "w:gz") as dst:
            for info, body in members:
                if info.name == "./usr/lib/miclip/miclip_purpose.so":
                    continue
                dst.addfile(info, io.BytesIO(body) if body is not None else None)
            for dirname in ("./usr", "./usr/lib", "./usr/lib/miclip", "./usr/share", "./usr/share/licenses", "./usr/share/licenses/miclip"):
                if dirname not in existing:
                    add_tar_dir(dst, dirname)
            add_tar_bytes(dst, "./usr/lib/miclip/miclip_purpose.so", plugin.read_bytes(), 0o644)
            add_tar_bytes(dst, "./usr/share/licenses/miclip/LICENSE", (ROOT / "LICENSE").read_bytes(), 0o644)
        new_control = (tdir / "control.tar.gz").read_bytes()
        new_data = (tdir / "data.tar.gz").read_bytes()

    entries["control.tar.gz"] = new_control
    entries["data.tar.gz"] = new_data
    ordered = [("debian-binary", entries["debian-binary"]), ("control.tar.gz", new_control), ("data.tar.gz", new_data)]
    deb_path.write_bytes(write_ar(ordered))


def rewrite_rpm(rpm_path: Path, plugin: Path, workdir: Path) -> None:
    if shutil.which("rpmbuild") is None:
        print("warning: rpmbuild not found; leaving rpm without a refresh", file=sys.stderr)
        return
    arch_dir = rpm_path.parent
    desktop = (arch_dir / "miclip.desktop").read_text()
    top = workdir / "rpmbuild"
    (top / "SPECS").mkdir(parents=True, exist_ok=True)
    spec = top / "SPECS" / "miclip.spec"
    desktop_lines = "\n".join(desktop.rstrip("\n").splitlines())
    spec.write_text(f"""Name: miclip
Version: {VERSION}
Release: 1
Summary: Xiaomi HyperConnect clipboard and history
License: MIT
BuildArch: x86_64
AutoReqProv: no
Requires: gtk4 >= 4.14
%global debug_package %{{nil}}

%description
MiClip is a desktop application.

%install
rm -rf %{{buildroot}}
install -d %{{buildroot}}/opt/miclip
install -m 755 {arch_dir}/miclip %{{buildroot}}/opt/miclip/miclip
install -m 644 {arch_dir}/icon.png %{{buildroot}}/opt/miclip/icon.png
install -m 644 {arch_dir}/.mygo-files %{{buildroot}}/opt/miclip/.mygo-files
install -d %{{buildroot}}/usr/bin
ln -s ../../opt/miclip/miclip %{{buildroot}}/usr/bin/miclip
install -d %{{buildroot}}/usr/share/applications
cat > %{{buildroot}}/usr/share/applications/miclip.desktop <<'DESKTOP'
{desktop_lines}
DESKTOP
install -Dm644 {arch_dir}/miclip-256x256.png %{{buildroot}}/usr/share/icons/hicolor/256x256/apps/miclip.png
install -Dm644 {arch_dir}/miclip-512x512.png %{{buildroot}}/usr/share/icons/hicolor/512x512/apps/miclip.png
install -Dm644 {plugin} %{{buildroot}}/usr/lib/miclip/miclip_purpose.so
install -Dm644 {ROOT / "LICENSE"} %{{buildroot}}/usr/share/licenses/miclip/LICENSE

%post
{POSTINST.replace('%', '%%')}
%preun
{PRERM.replace('%', '%%')}
%postun
{POSTRM.replace('%', '%%')}

%files
/opt/miclip
/usr/bin/miclip
/usr/share/applications/miclip.desktop
/usr/share/icons/hicolor/256x256/apps/miclip.png
/usr/share/icons/hicolor/512x512/apps/miclip.png
/usr/lib/miclip/miclip_purpose.so
/usr/share/licenses/miclip/LICENSE
""")
    cmd = [
        "rpmbuild", "-bb", "--define", f"_topdir {top}", "--define", "_target_cpu x86_64",
        str(spec),
    ]
    subprocess.run(cmd, check=True)
    built = list((top / "RPMS").glob("**/*.rpm"))
    if not built:
        raise SystemExit("rpmbuild produced no output")
    shutil.copy2(built[0], rpm_path)


def rewrite_pkgbuild(pkg_path: Path, tar_path: Path, plugin: Path, icons: list[Path]) -> None:
    tar_sha = sha256(tar_path)
    icon_shas = [sha256(p) for p in icons]
    checksums = " ".join(f"'{h}'" for h in [tar_sha] + icon_shas)
    pkg_path.write_text(f"""# Maintainer: xtccc <small_parking@outlook.com>
pkgname='miclip'
pkgver='{VERSION}'
pkgrel=1
pkgdesc='Xiaomi HyperConnect clipboard and history'
arch=('x86_64')
license=('MIT')
depends=('gcc-libs' 'glibc' 'gtk4>=1:4.14' 'hicolor-icon-theme' 'kcoreaddons' 'libglvnd' 'purpose' 'qt6-base')
optdepends=('libsecret: store secrets in the system keyring' 'dolphin: KDE Dolphin Share menu integration' 'wl-clipboard: Wayland file clipboard support')
options=('!strip' '!debug')
source=('miclip-{VERSION}-linux-amd64.tar.gz' 'miclip-256x256.png' 'miclip-512x512.png')
sha256sums=({checksums})

package() {{
\tcd "$srcdir"
\tinstall -d "$pkgdir"/opt/miclip
\tcp -dR -- icon.png miclip .mygo-files "$pkgdir"/opt/miclip/
\tfind "$pkgdir"/opt/miclip -type d -exec chmod 755 {{}} +
\tfind "$pkgdir"/opt/miclip -type f -perm /111 -exec chmod 755 {{}} +
\tfind "$pkgdir"/opt/miclip -type f ! -perm /111 -exec chmod 644 {{}} +
\tinstall -d "$pkgdir"/usr/bin
\tln -s ../../opt/miclip/miclip "$pkgdir"/usr/bin/miclip
\tprintf '%s' '[Desktop Entry]
Type=Application
Name=MiClip
Comment=Xiaomi HyperConnect clipboard and history
Exec=/opt/miclip/miclip
Icon=miclip
Categories=Utility;
Terminal=false
StartupWMClass=miclip
' | install -Dm644 /dev/stdin "$pkgdir"/usr/share/applications/miclip.desktop
\tinstall -Dm644 miclip-256x256.png "$pkgdir"/usr/share/icons/hicolor/256x256/apps/miclip.png
\tinstall -Dm644 miclip-512x512.png "$pkgdir"/usr/share/icons/hicolor/512x512/apps/miclip.png
\tinstall -Dm755 miclip_purpose.so "$pkgdir"/usr/lib/qt6/plugins/kf6/purpose/miclip_purpose.so
\tinstall -Dm644 LICENSE "$pkgdir"/usr/share/licenses/miclip/LICENSE
}}
""")


def process(arch_dir_name: str, plugin_dir_arch: str) -> None:
    d = BUILD / arch_dir_name
    if not d.is_dir():
        return
    plugin = BUILD / "dolphin-plugin" / plugin_dir_arch / "miclip_purpose.so"
    if not plugin.exists():
        print(f"warning: no plugin for {arch_dir_name} at {plugin}; skipping", file=sys.stderr)
        return
    tar_path = d / f"miclip-{VERSION}-linux-{arch_dir_name.split('-')[1]}.tar.gz"
    if len(arch_dir_name.split("-")) > 1 and arch_dir_name.endswith("amd64"):
        tar_path = d / f"miclip-{VERSION}-linux-amd64.tar.gz"
    deb = d / f"miclip_{VERSION}_amd64.deb"
    rpm = d / f"miclip-{VERSION}-1.x86_64.rpm"
    if tar_path.exists():
        rewrite_tar(tar_path, plugin, [d / "miclip-256x256.png", d / "miclip-512x512.png", ROOT / "LICENSE"])
    if deb.exists():
        rewrite_deb(deb, plugin)
    if rpm.exists():
        with tempfile.TemporaryDirectory() as td:
            rewrite_rpm(rpm, plugin, Path(td))
    if (d / "PKGBUILD").exists():
        icons = [d / "miclip-256x256.png", d / "miclip-512x512.png"]
        rewrite_pkgbuild(d / "PKGBUILD", tar_path, plugin, icons)


def main() -> None:
    process("linux-amd64", "linux-amd64")
    process("linux-arm64", "linux-arm64")


if __name__ == "__main__":
    main()
