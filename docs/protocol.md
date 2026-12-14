# 小米 HyperConnect 跨设备剪贴板：逆向后的协议笔记

本文记录在本机上实际跑通的协议路径，对应 `vendor/mi-clip/src` 中的实现。小米没有公开
这套协议；以下内容来自社区实现（mi-clip）与本地抓包/日志的交叉验证，属于互操作（
interoperability）性质的逆向，不保证对所有 HyperOS 版本、所有机型成立。

参与方：

| 角色 | 组件 |
| --- | --- |
| 手机 | `com.miui.mishare.connectivity`、`com.milink.service`（系统内置「小米互联」） |
| 电脑 | 本仓库的 `miclip`，纯用户态，不加载任何小米库 |
| 云端 | `account.xiaomi.com`（登录）、`sts-idm.api.io.mi.com`（换票）、`idm.api.io.mi.com`（证书） |

整体流程：

```
扫码授权 miconnect ──> serviceToken + ssecurity ──> 账号证书 + 设备证书
                                                         │
mDNS 发现 _lyra-mdns._udp ──> UDP/KCP ──> Lyra 握手（P-256 ECDH）──> AES-GCM 会话
                                                         │
                                     universalClipboard(topic 2) 文本
```

---

## 1. 令牌：扫码、换票、领证

### 1.1 申请登录二维码

```
GET https://account.xiaomi.com/longPolling/loginUrl?sid=miconnect&_json=true
User-Agent: Mozilla/5.0 MiClip
```

`sid=miconnect` 是关键：它请求的是小米「互联 / Mi Connect」这个服务，而不是网页登录。
响应（可能带 `&&&START&&&` 前缀）里有：

- `loginUrl`：要编码成二维码的 URL；
- `lp`：长轮询地址（`https://*.lp.account.xiaomi.com/lp/s?k=...`）；
- `timeout`：通常 300 秒。

用手机（已登录目标小米账号）扫码并确认后，轮询 `lp`：

```json
{
  "code": 0,
  "ssecurity": "...",
  "location": "https://sts-idm.api.io.mi.com/sts?...",
  "nonce": 123456789,
  "passToken": "...",
  "userId": 1234567890,
  "cUserId": "..."
}
```

这里拿到的是**一次性的授权凭据**。`ssecurity` 是后续所有 API 请求的根密钥。

### 1.2 用 STS 换 serviceToken

```
GET <location>&clientSign=<base64(sha1("nonce=<nonce>&<ssecurity>"))>
```

响应 `Set-Cookie: serviceToken=...`。保存：

```json
{
  "sid": "miconnect",
  "userId": "...",
  "cUserId": "...",
  "ssecurity": "...",
  "serviceToken": "..."
}
```

这就是「令牌」的最终形态：`serviceToken` 是 `miconnect` 服务的登录态，`ssecurity` 用来
加密请求体。二维码授权只能消费一次，`location` 也一样。

### 1.3 调 IDM 接口时的加密与签名

所有证书接口都走 `https://idm.api.io.mi.com/app<path>`，请求体是表单：

```
_nonce=<base64(12B)>&data=<base64(iv||AES-256-GCM)>&rc4_hash__=<salt>&signature=<base64(sha256(...))>
```

- 请求密钥 `key = SHA256(ssecurity || nonce)`；
- `data = iv || AES-256-GCM(key, iv, plaintext)`，`iv` 12 字节；
- `signature = SHA256("POST&<path>&data=<data>&rc4_hash__=<salt>&<base64(key)>")`；
- 请求头固定带 `MIOT-ENCRYPT-ALGORITHM: ENCRYPT-AES`、`SHA-ALGORITHM: HASH-SHA256`、
  `X-XIAOMI-PROTOCAL-FLAG: PROTOCAL-HTTPS`（原文如此，拼写是官方的）；
- Cookie：`serviceToken=...; cUserId=...`；
- 响应同样是 base64 的 `iv||GCM`，解出来才是 JSON。

### 1.4 两张证书

1. **账号证书** `lv2Cert`：

   ```
   POST /appgateway/miot/miconnect_server/MiconnectService/common/lv2Cert
   body: "{}\n"
   ```

   结果里的 `result.cert` 即 PEM。它由小米 CA 签发，把当前 `userId` 和一个公钥绑定。

2. **设备证书** `lyra/getCert`：本地先生成 P-256 私钥（`device.json`），
   构造 CSR，Subject CN 为：

   ```
   lyra.<base64url(sha256(did || userId))>.<did>.14
   ```

   - `did`：4 字节随机数的 base64url；
   - `14`：设备类型（电脑端）；
   - `body: {"did":..., "deviceType":14, "csr":..., "uniDid":"", "preDid":"", "preUid":0}`。

   结果写 `device-cert.pem`。之后每次局域网握手都用这把私钥签名。

> 安全含义：`~/.local/share/mi-clip/` 里的 `session.json`、`account.pem`、`device/`
> 等价于「这个小米账号授权了一台互联设备」。文件权限都是 0600，不要同步/上传。

---

## 2. 发现：mDNS `_lyra-mdns._udp`

手机在局域网里广播：

```
服务类型: _lyra-mdns._udp.local.
TXT: AppData=<base64>
```

`AppData` 解出来是小米自定义的二进制（见 `src/advertisement.rs`）：

| 偏移 | 内容 |
| --- | --- |
| 0..2 | flags（大端 u16） |
| 2 | device_type（1=手机，2=平板，14=电脑） |
| 3..7 | device_id（4 字节） |
| 7.. | 按 flags 跳过的可选字段，然后是 TLV |

TLV：`tag u8 | len u8 | value`，其中：

- `tag 10`：连接信息，`value[0] & 1` 时 `value[1..3]` 是 KCP 端口（大端）；
- `tag 2`：机型名（UTF-8）；
- `tag 0`：扩展能力位。

电脑端不需要注册自己的 mDNS 服务：手机分享页里出现电脑名，是连接建立后收到的
「设备 + 服务能力」广播。

---

## 3. 可靠 UDP：KCP 精简层

Lyra 直接用 UDP，自带一个 KCP 风格的重传层（`src/transport.rs`、`src/wire.rs`）。
每个报文 24 字节头：

```
0x00  magic   0x12345678 (LE)
0x04  command 81=push 82=ack 83=wask 84=win
0x05  fragment 剩余分片数
0x06  wnd     固定 128
0x08  timestamp (ms, LE)
0x0c  sn (LE)
0x10  una (LE)
0x14  length (LE)
0x18  body
```

- 发送窗口 128，350ms 未确认重发；
- 单包 body 上限 1200-24 字节，按 `fragment` 递减重组；
- 总消息上限 128 KiB。

握手、能力广播、剪贴板文本都在这条通道上。

---

## 4. Lyra 握手

消息外面套一层很薄的「帧」：`kind u8 | 4 u8 | len u16(BE) | body`，`len` 包含这 4 字节头。
常用 kind：

| kind | 含义 |
| --- | --- |
| `0x09` | 设备信息 / 认证请求 |
| `0x11` | 逻辑消息（握手 notify、Finished、加密业务） |
| `0x29` | Networking 模块的加密载荷（能力广播、剪贴板） |

### 4.1 客户端 Hello

`0x09` 帧里是 protobuf 风格的 TLV（字段号 + wire type）：

```
1: timestamp_ms
2: device_info {
     2: "A1B2C3D4"          本地 device id（十六进制）
     3: 1
     4: <4 字节 device id>
     5: 14                  电脑
     6: "Clip"              显示名
     11: "Linux standalone" 操作系统描述
     12: {1:1}
   }
3: 256
4: auth                   ← 见下
```

`auth` 证明「我知道这个账号的 ssecurity」，由 `sync_auth()` 生成：

```
feature = {1: salt(8B), 2: sha256(salt || sha256(uid))}
handshake = {1:1, 2: client_hello}
client_hello = {1:1, 2:{1:1, 2: random32, 3:16, 4:8, 5:{1:1, 2: P-256 公钥(65B)}}}
```

没有明文密码，也没有把 `ssecurity` 发出去。

### 4.2 服务端 Notify

手机回 `0x11`，里面包含：

- 密码套件：`{1:1, 3:16, 4:8, 2: random32, 5: {1:1, 2: 临时 P-256 公钥}}`；
- 账号证书、设备证书链；
- 对「服务端临时公钥 || 客户端临时公钥」的 ECDSA 签名。

客户端校验（`verify_credential()`）：

1. 设备证书的 issuer == 账号证书的 subject；
2. 证书在有效期内，签名算法为 ECDSA-SHA256；
3. CN 形如 `lyra.<hash>.<did>.<type>`，其中
   `hash == base64url(sha256(did || userId))`——**证明对方属于同一个小米账号**；
4. 设备证书公钥验证临时密钥签名。

### 4.3 会话密钥

```
shared = P-256 ECDH(client_ephemeral, server_ephemeral)
salt   = 32 字节协议常量（见 handshake.rs，所有设备相同）
info   = client_random || server_random
key    = HKDF-SHA256(salt, shared, info, 32B)
```

随后手机发 `Finished`：AES-256-GCM 加密的 `shared || server_public`，解出来一致才确认
双方密钥相同。之后所有业务载荷都是 `iv(12B) || AES-256-GCM(key, plaintext)`。

### 4.4 能力广播

客户端发 `0x29` 加密包，内容是自己的设备信息与 `services` 列表：

```
universalClipboard @ com.milink.service
miLyraShare        @ com.xiaomi.hyperConnect   （文件分享）
miLyraShareTransfer@ com.xiaomi.hyperConnect
```

手机回自己的 42 个服务（`universalClipboard@com.milink.service` 就在里面）。看到这个
服务，剪贴板通道才算可用。

---

## 5. 剪贴板报文

`0x29` 解密后的明文（`src/message_center.rs`）：

```
[0x01]                          networking 模块 envelope
  field 1 = 4                   module/type
  field 8 = message {
    field 1 = message-center packet
  }
```

message-center packet 是紧凑的 topic 列表：

```
packet_flags u8
repeat:
  topic_id u8
  (base_len << 4) | sequence
  base[base_len]
  extension_len (7-bit varint，高位置 1 表示还有一字节)
  extension[extension_len]
```

剪贴板 topic：

- `topic_id = 2`（`universalClipboard`）
- `base = [sequence << 1, 236]`
  - 最低位 0 表示「内联文本」；
  - `236` 是 mime 编号（text/plain）。
- `extension = UTF-8 文本`，长度 1..=3072。

发送时 `sequence` 在 1..=127 之间循环递增；接收端只接受 `base[0] & 1 == 0` 且
`base[1] == 236` 的 topic，其它内容标记为「不支持」而不是当成空剪贴板。

其它 topic id：`1 power`、`3 relay`、`4 handoff`、`5 notify`、`254/255 扩展定义`。

文件/图片走的是同一 topic 的「懒通告」：`base[0] & 1 == 1`，extension 是文件名，
真正的字节要手机再发起文件通道请求（KCP + SDK TLV + Protobuf），不在本文范围内。

### 5.1 本机采集：X11、Klipper 与 data-control

协议之外，Linux 侧还要解决「后台服务怎么看到用户刚复制的东西」。三种来源并存：

| 来源 | 机制 | 能看到什么 |
| --- | --- | --- |
| X11 / XWayland | `x11rb` 读 `CLIPBOARD`、`TARGETS`、`text/uri-list` | X11 应用复制的文本、文件；X11 截图 |
| Klipper | `org.kde.klipper.getClipboardContents()` | **所有**文本复制，包括 Wayland 原生应用 |
| data-control | `ext_data_control_manager_v1`（`wl-clipboard-rs`） | Wayland 原生应用复制的 `text/uri-list` |

关键点：

- Wayland 的选区由复制方持有，普通客户端必须获得键盘焦点才会收到 offer；后台服务没有
  窗口，因此读不到。
- KWin 只在 X11 窗口获得焦点时把 Wayland 选区桥接到 XWayland，所以 `arboard`/`xclip`
  在后台看到的是**上一次**的 X11 内容。
- Plasma 6 提供 `ext_data_control_manager_v1`，允许后台客户端监听并读取选区。判断依据：

  ```sh
  wayland-info | grep data_control
  # ext_data_control_manager_v1（KWin 只提供这个，没有 zwlr_data_control）
  ```

- Klipper 只保存文本类 MIME，不保存 `text/uri-list`，所以文件必须走 data-control。
- data-control 的 watcher 线程把 `text/uri-list` 解析成本地路径，带一个递增序号发布；
  剪贴板 worker 缓存「当前内容」，让每个设备会话和本地历史都拿到同一份值，而不是被第一个
  消费者吃掉。
- 若复制的文本本身是一串 `file://` URI（`wl-copy`、浏览器拖拽等），也按文件处理。
- 兜底顺序：Klipper 新文本 > data-control 新文件 > X11/arboard；任一来源变化都会让
  `counter` 递增，协议层再按 `last_text`/hash 做回环抑制。

实现位置：`src/clipboard_linux.rs`（Klipper、X11、worker 缓存）、
`src/clipboard_wayland.rs`（data-control watcher）。

---

## 6. 一次完整的文本同步

电脑 → 手机：

1. Klipper/arboard 发现剪贴板变化，取到 UTF-8 文本；
2. 组 `universalClipboard` topic，`sequence` 递增；
3. 用会话密钥 AES-256-GCM 加密，套 `0x29` 帧，KCP 发送；
4. 手机解密后写入系统剪贴板，任意 App 可粘贴。

手机 → 电脑：

1. 手机复制触发同样的 topic；
2. 电脑解密、校验 topic/mime；
3. 通过 `org.kde.klipper.setClipboardContents()` 写入 Plasma 剪贴板
   （非 KDE 桌面回退 arboard/X11）；
4. 同时写入本地历史，更新 `last_text` 防止回环。

回环抑制有两层：协议层的 `last_text` 和剪贴板 worker 的 `hash`/`counter`。手机把自己
刚收到的文本再广播回来时，不会被再次写回手机。

电脑 → 手机（文件）：

1. Dolphin 在 Wayland 选区上只提供 `text/uri-list`（没有 `text/plain`）；
2. data-control watcher 拿到 URI 列表并解析成本地路径；
3. worker 按路径+大小+指纹构造 `Offer`，发一条「懒通告」：`base[0] & 1 == 1`，
   extension 是文件名，`base[1]` 是 MIME 编号（如 png=157）；
4. 手机在兼容应用里粘贴时，反向请求文件通道，电脑再按偏移发送真实字节
   （KCP + SDK TLV + AES-GCM），手机回执完成。

---

## 7. 为什么手机不用装 App

- 手机侧全程使用系统自带的 `com.miui.mishare.connectivity` / `com.milink.service`；
- 电脑只是「另一台同账号的互联设备」，用的是官方协议；
- 不需要 root、不需要 Xposed、不需要无障碍服务。

对比另一种思路（如 FastSync）：在手机装 APK + 无障碍服务监听剪贴板，再自己走 HTTP
传电脑。那种方案要装 App、耗电、且 HyperOS 会杀后台；本方案只依赖系统互联。

---

## 8. 已知边界

- 文本上限 3072 字节；更长内容需要走文件/富文本通道（未实现完整）。
- Wayland 原生应用复制的文件已经支持（`ext-data-control` + `text/uri-list`）；直接复制
  **图片像素**（截图工具）仍只走 X11，Wayland 截图暂不同步。
- 手机端粘贴文件取决于应用支持的 MIME；图片、PDF、Office 较稳，未知扩展名会以
  `application/octet-stream` 通告。
- 密码管理器：X11 的 `x-kde-passwordManagerHint` 会被识别并拒绝同步；Wayland 下依赖
  Klipper 自身的敏感内容过滤。
- 证书/令牌会过期（账号证书有有效期），过期后重新 `miclip login`。
- 不同 HyperOS 版本的字段可能变化；本机验证版本为 HyperOS 3（REDMI K80）。

---

## 9. 参考

- [mnhkahn/mi-clip](https://github.com/mnhkahn/mi-clip)（MIT）：协议实现与逆向
- [LI8QIAO/mi-clip-linux](https://github.com/LI8QIAO/mi-clip-linux)（MIT）：Linux 移植
- [小米互联隐私政策 · 跨设备剪贴板](https://privacy.mi.com/Miinterconnectivity/zh_CN/)
- [KCP](https://github.com/skywind3000/kcp)：可靠 UDP 的序号/重传模型
- 本仓库代码索引：
  - 账号与证书：`vendor/mi-clip/src/account.rs`
  - mDNS 与 AppData：`src/discovery_linux.rs`、`src/advertisement.rs`
  - KCP：`src/transport.rs`、`src/wire.rs`
  - 握手：`src/handshake.rs`
  - 剪贴板报文：`src/message_center.rs`
  - Klipper 集成：`src/clipboard_linux.rs`
