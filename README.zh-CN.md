# MiClip

[English](README.md) · 中文

小米「互联」跨设备剪贴板的原生桌面客户端。电脑复制，手机长按粘贴；手机复制，电脑直接
Ctrl+V。手机端只用系统自带的小米互联，不装 App、不 root、不需要无障碍服务。

MiClip 用 Go + [MyGo](https://mygo.run) 原生 UI 编写：没有 WebView、没有 Electron，
一个几 MB 的单文件程序。

![MiClip 历史窗口](docs/screenshots/main.png)

Windows 10（桥接虚拟机，已连接两台小米设备）：

![MiClip on Windows 10](docs/screenshots/windows.png)

## 功能

- 局域网内电脑与小米手机/平板双向同步文本（HyperOS / 小米互联）。
- 支持手机富文本剪贴板（小米笔记等）：自动通过 universalClipboard SDK 通道拉取纯文本。
- 本地剪贴板历史：搜索、点击复制、删除单条、清空。
- 本地图片剪贴板：读取 PNG、存入历史（带预览与尺寸）、点击写回系统剪贴板。
- 电脑复制文件/图片后，手机兼容应用可直接粘贴（懒通告 + SDK 文件数据通道，真机已验证）。
- 原生小米互传（`miLyraShare` / `miLyraShareTransfer`）双向文件分享：手机系统分享面板选择本机可直接发送到电脑（默认保存到 `~/Downloads`）；托盘菜单「发送文件到手机…」选择文件后，手机在通知栏点「接收」即可保存；分享面板与接收通知中的设备名使用本机 hostname（真机已验证）。
- 敏感剪贴板过滤：带 `x-kde-passwordManagerHint` 标记的密码管理器内容不入库、不同步。
- 启动时复用上次发现的局域网端点（`last-endpoints.json`），mDNS 稀疏时也能快速重连。
- 小米账号扫码登录一次，凭据保存在本机，之后复用。
- 可导入已有 `mi-clip` 的登录态，不用重新扫码。
- 托盘图标、连接状态、暂停同步。
- KDE Dolphin：选中文件右键 → 分享 →「通过 MiClip 发送到手机…」（Purpose 插件，deb/rpm/PKGBUILD 和 AUR 包会一并安装）。
- KDE Plasma：通过 Klipper 读写，Wayland 原生复制在后台也能拿到；文件列表通过
  `ext-data-control` 读取，X11 回退 `xclip`。
- Windows：文本与图片剪贴板及历史（暂不支持文件列表）。

## 下载

到 [Releases](https://github.com/xtccc/miclip/releases) 下载：

| 平台 | 文件 |
| --- | --- |
| Debian / Ubuntu | `miclip_*_amd64.deb` |
| Fedora / openSUSE | `miclip-*.x86_64.rpm` |
| Arch Linux | `yay -S miclip-bin` 或 `paru -S miclip-bin` — [AUR `miclip-bin`](https://aur.archlinux.org/packages/miclip-bin) |
| 通用 Linux | `miclip-*-linux-amd64.tar.gz`（内含 `install.sh`） |
| Windows | `miclip-setup-*-amd64.exe` |

Arch Linux 通过 AUR 包 `miclip-bin` 原生支持（非 Arch 官方仓库）；该包会安装
MiClip 应用及 KDE Dolphin 分享插件，并自动处理 Qt/KF6 Purpose 依赖。

Linux 运行要求：GTK 4.14+、支持 StatusNotifierItem 的托盘（KDE，或装了扩展的
GNOME）；Wayland 文件还需要 `wl-clipboard`。

## 首次使用

1. 启动 MiClip。
2. 用手机「小米互联」或系统相机扫描二维码，确认登录。
3. 手机和电脑需在同一局域网，并登录同一个小米账号。

如需复用已有 `mi-clip` 的登录态，点「从 mi-clip 导入」即可读取
`~/.local/share/mi-clip`，直接开始同步。

![MiClip 登录](docs/screenshots/login.png)

## 从源码构建

要求：Go 1.27+；运行原生 UI 需要 GTK 4.14+（编译只需要 Go）。

```sh
git clone https://github.com/xtccc/miclip.git
cd miclip
go tool mygo build            # 当前平台
go tool mygo build -platform linux/amd64,windows/amd64
go test ./...
```

`mygo build` 会把产物写到 `build/<os>-<arch>/`：Linux 的 `.deb`、`.rpm`、
`.tar.gz`，Windows 的 NSIS 安装包 `.exe`（Linux 上需要安装 `nsis`、`rpm`、
`dpkg`）。每个 `v*` 标签由 `.github/workflows/release.yml` 自动构建并发布。

## 实现原理

MiClip 实现了手机系统互联服务使用的局域网协议：

1. **账号** — `sid=miconnect` 扫码登录，经 STS 换 `serviceToken`，再申请账号证书与
   P-256 设备证书。
2. **发现** — mDNS `_lyra-mdns._udp`，`AppData` TXT 里是设备信息。
3. **传输** — UDP + 类 KCP 可靠层，再做 Lyra 握手：P-256 ECDH、HKDF-SHA256、
   AES-256-GCM，校验证书同属一个账号。
4. **剪贴板** — `universalClipboard`（topic 2），单条最多 3072 字节 UTF-8。

协议笔记见 [docs/protocol.md](docs/protocol.md)。

## 限制

- 单条内联文本最多 3072 字节；更长的文本会通过富文本 SDK 通道按需拉取。
- 图片剪贴板上限 32 MiB；Linux 接受系统剪贴板提供的 PNG 目标，Windows 支持 CF_DIBV5、CF_DIB 与 PNG。
- 敏感剪贴板过滤依赖 X11 `TARGETS` 的 `x-kde-passwordManagerHint` 标记，纯 Wayland 且无 `DISPLAY` 时不生效。
- 首次发现需要手机解锁、账号一致。
- 这是互操作性项目，不是小米官方客户端；HyperOS 升级可能导致失效。

## 隐私

凭据（serviceToken、证书、设备私钥）保存在
`~/.config/MiClip/credentials.json`（Linux，权限 0600），Windows 上是
`%APPDATA%\MiClip\credentials.json`。剪贴板内容只在局域网内加密传输，没有遥测。

## 许可

MIT。见 [LICENSE](LICENSE)。
