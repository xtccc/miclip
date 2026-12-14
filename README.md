# MiClip

[中文](README.zh-CN.md) · English

A native desktop client for Xiaomi HyperConnect's shared clipboard. Copy on your
Linux or Windows PC and paste on a Xiaomi phone, or the other way round. The
phone only uses the built-in **小米互联** service — no app, no root, no
accessibility service on the phone.

MiClip is written in Go with [MyGo](https://mygo.run) native UI: no webview, no
Electron, a few MB binary.

![MiClip history window](docs/screenshots/main.png)

## Features

- Bidirectional text clipboard between the PC and a Xiaomi phone/tablet on the
  same LAN (HyperOS / 小米互联).
- Local clipboard history: search, click to copy, delete one, clear all.
- One-time QR login with your Xiaomi account; credentials stay on this machine.
- Can import the login state of the Rust `mi-clip` client, so existing users do
  not scan again.
- Tray icon, connection status, pause sync.
- KDE Plasma: reads/writes through Klipper, so native Wayland copies work in
  the background. Wayland file lists (`text/uri-list`) are read through
  `ext-data-control`; X11 falls back to `xclip`.
- Windows: text clipboard and history (no file lists yet).

## Download

Grab the latest release from the [releases page](https://github.com/xtccc/miclip/releases):

| Platform | File |
| --- | --- |
| Debian / Ubuntu | `miclip_*_amd64.deb` |
| Fedora / openSUSE | `miclip-*.x86_64.rpm` |
| Any Linux | `miclip-*-linux-amd64.tar.gz` (contains `install.sh`) |
| Windows | `miclip-setup-*-amd64.exe` |

Linux requirements: GTK 4.14+, a tray that supports StatusNotifierItem (KDE,
GNOME with an extension), and for Wayland files `wl-clipboard`.

## First run

1. Start MiClip.
2. Scan the QR code with the phone's **小米互联** or system camera, and confirm.
3. The phone and the PC must be on the same LAN and logged into the same Xiaomi
   account.

If you already used the Rust `mi-clip` client, press **从 mi-clip 导入**; MiClip
reuses `~/.local/share/mi-clip` and starts syncing immediately.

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

The protocol notes live in [docs/protocol.md](docs/protocol.md). The Rust
implementation used as the reference is [mnhkahn/mi-clip](https://github.com/mnhkahn/mi-clip)
(MIT) and its Linux port.

## Limitations

- Inline text is limited to 3072 bytes per item.
- Wayland file copy is supported; directly copied image pixels are not yet.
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

MIT. Protocol work derived from [mi-clip](https://github.com/mnhkahn/mi-clip)
by mnhkahn and [mi-clip-linux](https://github.com/LI8QIAO/mi-clip-linux) by
LI8QIAO; see [LICENSE](LICENSE).
