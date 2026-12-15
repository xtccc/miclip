# AUR 发布说明

这里准备的是二进制包 `miclip-bin` 的 PKGBUILD（x86_64），安装 GitHub Release 的
`miclip-<version>-linux-amd64.tar.gz`，其中包含应用本体和 Dolphin Purpose 插件
`miclip_purpose.so`。

## 一次性准备

1. 注册 AUR 账号：<https://aur.archlinux.org/register/>
2. 在 AUR 账号的 **My Account → SSH Public Key** 中粘贴公钥，例如：
   ```sh
   cat ~/.ssh/id_ed25519.pub
   ```
   （没有密钥就先生成：`ssh-keygen -t ed25519`。）
3. 测试 SSH：
   ```sh
   ssh aur@aur.archlinux.org
   ```

## 发布前先更新版本和校验和

AUR 的 `source` 指向 GitHub Release 资产，必须先完成 GitHub Release：

1. 修改 `mygo.json` 的 `version`（例如 `0.1.4`），提交并打 tag：
   ```sh
   git tag v0.1.4
   git push origin v0.1.4
   ```
   Release workflow 会构建 Linux 包、Windows exe 并发布资产。
2. 用新建的 Linux tar.gz 计算校验和，并更新
   `packaging/aur/miclip-bin/PKGBUILD` 里的 `pkgver`、`sha256sums`：
   ```sh
   curl -LO https://github.com/xtccc/miclip/releases/download/v0.1.4/miclip-0.1.4-linux-amd64.tar.gz
   sha256sum miclip-0.1.4-linux-amd64.tar.gz
   ```
3. 生成 `.SRCINFO`：
   ```sh
   cd packaging/aur/miclip-bin
   makepkg --printsrcinfo > .SRCINFO
   ```
   本地可用 `makepkg -si` 先测试构建安装。

## 上传到 AUR

首次创建包（AUR 上还没有 `miclip-bin`）：

```sh
git init miclip-bin
cd miclip-bin
cp ../xiaomi-snipaste/client/packaging/aur/miclip-bin/{PKGBUILD,.SRCINFO} .
git remote add aur ssh://aur@aur.archlinux.org/miclip-bin.git
git add PKGBUILD .SRCINFO
git commit -m "Initial import: miclip-bin 0.1.4"
git push aur master
```

后续更新：只修改 `PKGBUILD`、重新生成 `.SRCINFO`，然后：

```sh
cd miclip-bin
git add PKGBUILD .SRCINFO
git commit -m "Update to 0.2.0"
git push
```

AUR 只托管 `PKGBUILD`/`.SRCINFO` 等配方，不托管二进制；用户通过 AUR helper
（如 `yay -S miclip-bin`）或手动 `git clone` + `makepkg -si` 安装。
