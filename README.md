# MiClip

[中文](README.zh-CN.md) · English

A native desktop client for Xiaomi HyperConnect's shared clipboard. Copy on your
Linux or Windows PC and paste on a Xiaomi phone, or the other way round. The
phone only uses the built-in **小米互联** service — no app, no root, no
accessibility service on the phone.

MiClip is written in Go with [MyGo](https://mygo.run) native UI: no webview, no
Electron, a few MB binary.

![MiClip history window](docs/screenshots/main.png)

Windows 10 (bridged VM, connected to two Xiaomi devices):

![MiClip on Windows 10](docs/screenshots/windows.png)

## Features

- Bidirectional text clipboard between the PC and a Xiaomi phone/tablet on the
  same LAN (HyperOS / 小米互联).
- Rich-text phone clipboard (Xiaomi Notes and similar): plain text is fetched
  over the universalClipboard SDK channel automatically.
- Local clipboard history: search, click to copy, delete one, clear all.
- Local image clipboard: PNG images are captured, stored with preview and
  dimensions, and can be written back to the system clipboard.
- Quick file copy/paste: copy any file on the PC and paste it in compatible
  phone apps; files are transferred on demand through a lazy offer and the SDK
  file channel without pre-sending (only WeChat verified on real devices).
- Native Mi Share (`miLyraShare` / `miLyraShareTransfer`) file sharing both
  ways: pick this PC in the phone's share sheet to save into `~/Downloads`;
  use the tray menu "发送文件到手机…" to send files after confirming the
  notification on the phone; the share sheet and receive notification use
  this machine's host name (verified on a real device).
- Sensitive clipboard filtering: content marked with
  `x-kde-passwordManagerHint` is neither stored nor synced.
- Cached LAN endpoints (`last-endpoints.json`) are reused at startup so a
  sparse mDNS answer does not delay reconnecting.
- Opt-in cross-subnet discovery (off by default): the "跨网段发现" button opens
  a panel to enable unicast mDNS probing and configure IPv4 CIDRs when the
  phone is on another subnet.
- One-time QR login with your Xiaomi account; credentials stay on this machine.
- Can import an existing `mi-clip` login, so you do not have to scan again.
- Tray icon, connection status, pause sync.
- KDE Dolphin: right-click selected files → Share → “Send via MiClip…” (Purpose
  plugin, installed by the deb/rpm/PKGBUILD packages and AUR package).
- KDE Plasma: reads/writes through Klipper, so native Wayland copies work in
  the background. Wayland file lists (`text/uri-list`) are read through
  `ext-data-control`; X11 falls back to `xclip`.
- Windows: text, image and file-list clipboard and history; file lists use `CF_HDROP`, so files and image files copied in Explorer are recorded as file entries; right-click files/folders in Explorer for “Send to phone (MiClip)” (folders are zipped automatically).

## Download

Grab the latest release from the [releases page](https://github.com/xtccc/miclip/releases):

| Platform | File |
| --- | --- |
| Debian / Ubuntu | `miclip_*_amd64.deb` |
| Fedora / openSUSE | `miclip-*.x86_64.rpm` |
| Arch Linux | `yay -S miclip-bin` or `paru -S miclip-bin` — [AUR `miclip-bin`](https://aur.archlinux.org/packages/miclip-bin) |
| Any Linux | `miclip-*-linux-amd64.tar.gz` (contains `install.sh`) |
| Windows x64 | `miclip-setup-*-amd64.exe` |
| Windows ARM64 | `miclip-setup-*-arm64.exe` |

Arch Linux is supported natively through the AUR package `miclip-bin` (not the
official Arch repositories); it installs MiClip and the KDE Dolphin Share
plugin, including the required Qt/KF6 Purpose dependencies.

Linux requirements: GTK 4.14+, a tray that supports StatusNotifierItem (KDE,
GNOME with an extension), and for Wayland files `wl-clipboard`.

## First run

1. Start MiClip.
2. Scan the QR code with the phone's **小米互联** or system camera, and confirm.
3. The phone and the PC must be on the same LAN and logged into the same Xiaomi
   account.

To reuse an existing `mi-clip` login, press **从 mi-clip 导入**; MiClip reads
`~/.local/share/mi-clip` and starts syncing immediately.

![MiClip login](docs/screenshots/login.png)

## Build from source

Requirements: Go 1.27+, GTK 4.14+ to run the native UI (building needs only Go).

```sh
git clone https://github.com/xtccc/miclip.git
cd miclip
go tool mygo build            # current platform
go tool mygo build -platform linux/amd64,windows/amd64
go test ./...
```

`mygo build` writes packages to `build/<os>-<arch>/`: `.deb`, `.rpm`, `.tar.gz`
and the NSIS setup `.exe` for Windows (install `nsis` and `rpm`/`dpkg` on
Linux). Releases are built by `.github/workflows/release.yml` on every `v*` tag.

## How it works

MiClip implements the same LAN protocol as the phone's system service:

1. **Account** — `sid=miconnect` QR login, STS exchange for a `serviceToken`,
   then an account certificate and a P-256 device certificate.
2. **Discovery** — mDNS `_lyra-mdns._udp`, device metadata in the `AppData` TXT
   record.
3. **Transport** — UDP with a KCP-like reliable layer, then a Lyra handshake:
   P-256 ECDH, HKDF-SHA256, AES-256-GCM, same-account certificate checks.
4. **Clipboard** — `universalClipboard` (topic 2) messages with up to 3072
   bytes of UTF-8 text.

The protocol notes live in [docs/protocol.md](docs/protocol.md).

## Limitations

- Inline text is limited to 3072 bytes per item; longer rich content is fetched
  through the SDK channel on demand.
- Image clipboard is limited to 32 MiB; Linux accepts PNG advertised on the
  system clipboard, Windows supports CF_DIBV5, CF_DIB, CF_BITMAP and PNG.
- Quick file copy/paste stores only file paths, so records expire if the source
  file is moved or deleted; folders copied to the clipboard are not zipped
  automatically (use the right-click menu to send a folder as zip). Clicking a
  file history entry writes it back as `CF_HDROP` on Windows (`text/uri-list`
  on Linux).
- Whether the phone can paste a file depends on the receiving app supporting
  system clipboard file/cross-device file URIs: only WeChat has been verified
  on real devices; WeCom, Feishu and similar apps do not support it. Plain text
  inputs will not turn files into text. Copying a file records a file entry,
  not a bitmap (use a screenshot tool or an app's “Copy image” for bitmaps).
- Sensitive clipboard filtering relies on the X11 `TARGETS` atom
  `x-kde-passwordManagerHint`; it is inactive on pure Wayland without `DISPLAY`.
- The phone must be unlocked and the Xiaomi account must match for the first
  discovery.
- This is an interoperability project, not an official Xiaomi client. HyperOS
  updates may break it.

## Privacy

Credentials (service token, certificates, device key) are stored in
`~/.config/MiClip/credentials.json` with mode 0600 on Linux, and
`%APPDATA%\MiClip\credentials.json` on Windows. Clipboard text never leaves
your LAN unencrypted, and MiClip has no telemetry.

## License

MIT. See [LICENSE](LICENSE).
