# check-keybox

检测 `keybox.xml` 中的证书链是否已被 Google 吊销 —— 单文件 Python 脚本，**零第三方依赖**，支持完全离线运行。

```
$ python check_keybox.py keybox.xml
[*] 文件：/home/xiao/keybox.xml
[*] 吊销列表：在线获取 https://android.googleapis.com/attestation/status，收录条目 512 条
--------------------------------------------------------------------
[1] algorithm=ECDSA，证书 3 张
  #1 叶子证书 Leaf/Device  serial=d5a8383f10343c90d17ac415df29657b  有效期至 2030-01-04
     └─ 未在 CRL 中（注意：未吊销 ≠ 一定能通过 Play Integrity，还需根证书为 Google 根、链签名正确等）
  #2 中间证书 Intermediate  serial=4f6f5e989e6367e90367b724b873c56c  有效期至 2030-01-04
     └─ 未在 CRL 中（...）
  #3 根证书 Root  serial=d50ff25ba3f2d6b3  有效期至 2034-11-18
     └─ 未在 CRL 中（...）
--------------------------------------------------------------------
【结论】该 keybox 的所有证书均未出现在 Google 吊销列表中。
```

---

## 这是什么

Android 的硬件级认证（Key Attestation → Play Integrity，以及部分应用/银行 App 的自有风控）依赖设备出厂时烧录在 TEE 里的 attestation key。有人会把设备里的这套密钥连同证书链导出成一个 `keybox.xml`（内含 EC 私钥 + 3 张证书），但也正因为如此，泄露、倒卖、滥用的 keybox 非常多。

Google 会把这些被滥用/泄露的证书吊销，官方吊销列表（CRL）是公开的：

```
https://android.googleapis.com/attestation/status
```

它是一份 JSON，键是证书序列号（十六进制），值是 `REVOKED` / `SUSPENDED` 状态、吊销原因、失效时间等。

**本脚本做的事**：读取 `keybox.xml`，解析出链上每张证书的序列号，逐条与 Google CRL 比对，告诉你这个 keybox 是否已经"报废"。它只做只读检测，不生成、不修改、不上传任何 keybox。

## 功能特性

- **零依赖**：只用 Python 3 标准库，不需要 `pip install` 任何东西，单个 `.py` 文件直接跑。
- **序列号按整数比较**：内部把十六进制序列号转成 int 再比对，彻底消除前导零（`00D5A8…` vs `D5A8…`）和大小写（`A5` vs `a5`）造成的漏判 —— 这是 v1 最常见的坑。
- **自动推断证书链**：通过 issuer/subject 关系判断链的顺序和角色（叶子/中间/根），不假设"第 0 张一定就是叶子证书"；链不完整时会明确警告。
- **区分状态**：CRL 命中时打印 `REVOKED` / `SUSPENDED`、原因（如 `KEY_COMPROMISE`）、失效时间与备注。
- **离线可用**：`--crl-file` 读本地 CRL，`--offline` 禁止联网，配合本地缓存可以在没有外网的环境（或在 CI 里）复现结果。
- **不会被网络挂死**：请求带线程级硬性看门狗超时。透明代理/黑洞路由会让 socket 层的 `timeout` 完全失效，这里用 `Thread.join(timeout)` 兜底，保证一定会返回并给出可操作的建议。
- **fail-closed**：如果在线 CRL 返回 0 条记录，脚本会直接报错而不是把 keybox 判为"有效"——防止被代理/网关塞了一份空内容当成"全部合规"。
- **可脚本化**：退出码区分三种结果，`--json` 输出结构化报告（人类可读内容走 stderr，stdout 永远是干净的 JSON），方便接进批处理或 CI。

## 环境要求

- Python **3.8+**（在 3.14 上验证通过），Windows / Linux / macOS 均可。
- 无第三方依赖，无需虚拟环境。
- 能直连 `android.googleapis.com` 的网络环境；否则请用代理或离线模式。

> **Windows 终端中文乱码？** 系统代码页是 GBK（936）时会这样。用 `chcp 65001` 切到 UTF-8 即可；重定向输出到文件时也可以设 `PYTHONIOENCODING=utf-8`。

## 使用方法

### 1）准备 CRL（可选，但推荐）

联网时脚本会自己拉取，并默认缓存 6 小时。想在受限网络下工作，就先手工下载一份：

```bash
# Linux / macOS / Git Bash
curl -o crl.json https://android.googleapis.com/attestation/status

# Windows PowerShell
Invoke-WebRequest -Uri https://android.googleapis.com/attestation/status -OutFile crl.json
```

### 2）检测

```bash
# 最常用：联网检测（自动使用/更新缓存）
python check_keybox.py keybox.xml

# 完全离线：只用本地 CRL，一个包都不发
python check_keybox.py keybox.xml --crl-file crl.json --offline

# 结构化输出，交给别的程序处理
python check_keybox.py keybox.xml --json > report.json

# 走本地代理（Clash / v2ray 等）
python check_keybox.py keybox.xml --proxy http://127.0.0.1:7890
# 或直接读环境变量
https_proxy=http://127.0.0.1:7890 python check_keybox.py keybox.xml

# 忽略缓存，强制刷新
python check_keybox.py keybox.xml --refresh
```

`keybox.xml` 参数是可选的，默认值就是当前目录下的 `keybox.xml`。

### 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `keybox` | `keybox.xml` | 要检测的 keybox.xml 路径 |
| `--crl-file PATH` | — | 使用本地 CRL JSON（`{"entries": {...}}` 或直接是 entries 对象） |
| `--offline` | 关 | 禁止联网，只允许 `--crl-file` 或本地缓存 |
| `--cache PATH` | `~/.cache/keybox-check/status.json` | CRL 缓存位置 |
| `--ttl SECONDS` | `21600`（6 小时） | 缓存有效期 |
| `--refresh` | 关 | 忽略缓存，强制联网刷新 |
| `--no-cache` | 关 | 既不读也不写缓存 |
| `--proxy URL` | 读环境变量 | HTTP(S) 代理，如 `http://127.0.0.1:7890` |
| `--url URL` | Google 官方地址 | CRL 地址（可换镜像源） |
| `--fetch-timeout SECONDS` | `15` | 单次网络请求超时（另加 5 秒线程兜底） |
| `--json` | 关 | 以 JSON 输出检测报告 |

### 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 所有证书均未出现在 CRL 中 |
| `1` | 检测到至少一张证书已被吊销 |
| `2` | 运行错误（文件不存在、XML/DER 解析失败、网络或缓存不可用） |

可以直接这样用：

```bash
if python check_keybox.py keybox.xml --offline --crl-file crl.json > /dev/null; then
    echo "keybox 可用"
else
    echo "keybox 已被吊销或无法判定"
fi
```

## 输出示例

### 命中吊销（退出码 1）

```text
[*] 文件：/home/xiao/keybox.xml
[*] 吊销列表：在线获取 https://android.googleapis.com/attestation/status（Cache-Control: max-age=300），收录条目 512 条
--------------------------------------------------------------------
[1] algorithm=ECDSA，证书 3 张
  #1 叶子证书 Leaf/Device  serial=d5a8383f10343c90d17ac415df29657b  有效期至 2030-01-04
     └─ [REVOKED] 命中 CRL，原因=KEY_COMPROMISE，过期=-，备注=-
  #2 中间证书 Intermediate  serial=4f6f5e989e6367e90367b724b873c56c  有效期至 2030-01-04
     └─ 未在 CRL 中（注意：未吊销 ≠ 一定能通过 Play Integrity，还需根证书为 Google 根、链签名正确等）
  #3 根证书 Root  serial=d50ff25ba3f2d6b3  有效期至 2034-11-18
     └─ 未在 CRL 中（注意：…）
--------------------------------------------------------------------
【结论】该 keybox 至少有一张证书已被 Google 吊销，无法通过硬件级认证。
```

### 链不完整 / 解析失败（退出码 2）

脚本**不会**在这种情况下给出"有效"结论，而是把无法判定的部分显式标出来：

```text
  [!] 第 2 张证书解析失败：ASN.1 长度越界
  [!] 链不完整（存在孤立或重复证书），余下证书按文件顺序附在末尾
  [!] 链的末端不是自签根证书，keybox 可能不完整
【结论】有证书未能解析，无法判定该 keybox 是否被吊销（详见上方错误）。
```

### JSON 输出

```json
{
  "file": "/home/xiao/keybox.xml",
  "crl_source": "在线获取 https://android.googleapis.com/attestation/status",
  "crl_entries": 512,
  "crl_skipped_keys": [],
  "keys": [
    {
      "algorithm": "ECDSA",
      "certificates": [
        {
          "index": 1,
          "role": "叶子证书 Leaf/Device",
          "serial_hex": "d5a8383f10343c90d17ac415df29657b",
          "serial_bytes_hex": "00d5a8383f10343c90d17ac415df29657b",
          "not_after": "2030-01-04T20:47:50+00:00",
          "revoked": true,
          "status": "REVOKED",
          "reason": "KEY_COMPROMISE",
          "expires": null,
          "comment": null
        }
      ],
      "parse_errors": []
    }
  ],
  "revoked": true,
  "incomplete": false
}
```

顶层字段说明：

- `crl_source`：本次结论依据的 CRL 来源（本地文件 / 缓存 / 在线地址），便于留痕。
- `crl_entries`：CRL 实际收录的条目数。
- `crl_skipped_keys`：CRL 里不是合法十六进制的键（正常应为空）。
- `revoked`：是否命中吊销，与退出码 1 对应。
- `incomplete`：是否有证书解析失败导致结论不可靠，为 `true` 时退出码为 2。

## 常见问题

**Q：一直卡住然后报"连接被静默丢弃"？**
受限网络（如中国大陆直连、公司防火墙）下 `android.googleapis.com` 常常是丢包而不是拒绝连接。用 `--proxy`（或 `https_proxy` 环境变量），或者先下载 `crl.json` 再 `--crl-file` 离线运行。

**Q：缓存放在哪，怎么清？**
默认 `~/.cache/keybox-check/status.json`（Windows 上是 `C:\Users\<你>\.cache\keybox-check\status.json`）。`--refresh` 强制刷新，`--no-cache` 完全不落盘，`--ttl` 调整有效期。

**Q：报告"在线 CRL 返回 0 条记录"？**
说明拿到的是一份空壳内容（多半是代理/网关的占位响应）。脚本此时拒绝判定为有效，请检查代理配置或改用 `--crl-file`。

**Q：报告"有 N 个 CRL 键不是合法十六进制，已跳过"？**
数据源里有非序列号的键（例如元数据字段）。它们会被跳过，不影响其余比对，正常情况下不会出现。

**Q：为什么提示 `[已过期]` 但结论仍是"未吊销"？**
CRL 只登记"被吊销"的证书，过期与否是另一回事。证书过期同样会导致认证失败，所以脚本单列出来提醒。

## 局限性

- **未吊销 ≠ 一定能通过 Play Integrity。** 通过认证还需满足：根证书是 Google 官方根、链内签名自洽、证书未过期、keybox 未被大量共享/风控标记等。本脚本只回答"有没有被 Google 列入吊销名单"这一个问题。
- 结论的可靠性取决于 CRL 来源的可信度。离线模式下请使用自行下载的官方 CRL。
- 只做本地解析与只读比对；不上传 keybox、私钥或任何指纹到任何服务器。

## ⚠️ 关于仓库中的 keybox.xml

仓库里的 `keybox.xml` 仅用于演示与自测。**请勿把你正在使用的 keybox 提交到公共仓库**：它包含 EC 私钥和设备唯一的 `DeviceID`，一旦公开即可被他人盗用，也更容易被反查并加入吊销名单。建议把 `keybox.xml`、`crl.json`、`*.cache` 之类加入 `.gitignore`。

## 许可

MIT License。仅供学习与自查用途；请自行确保使用方式符合当地法律法规与相关服务条款。
