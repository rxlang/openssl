# openssl — OpenSSL 原生包装库（x-lang C++ 扩展）

[![CI](https://github.com/rxlang/openssl/actions/workflows/ci.yml/badge.svg)](https://github.com/rxlang/openssl/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

`openssl` 是面向 [x-lang](https://github.com/rxlang/x-lang) 的 OpenSSL 完整原生包装库，使用 **C++17** 编写，通过 **ABI 2** 原生接口（`.so`）暴露 59 个导出函数。支持 TLS 客户端/服务端、内存 BIO 会话（可嵌进任意事件循环/自定义传输）、证书签发与校验、RSA/EC/Ed25519 密钥与签名、哈希/HMAC/HKDF/PBKDF2、AES-GCM / ChaCha20-Poly1305 AEAD 与通用对称加密。

> **关于与 `socket` 包的关系**：本包提供通用密码学、证书与基于 fd 或内存 BIO 的 `SSL*` 会话原语；`@rxlang/socket` 内部已直接静态链接 OpenSSL 并提供开箱即用的明文/TLS 统一 `Stream`、HTTPS、WSS、FTPS。两者互不冲突，可以单独使用，也可以组合使用（例如用本包生成证书/密钥或做内存 BIO 自定义隧道，用 `socket` 跑高层协议）。两者 `deps` 均为空，安装互不依赖。

## 功能一览

- **TLS / SSL**：TLS 1.2 / TLS 1.3（默认最低 TLS 1.2）、客户端/服务端 `SSL_CTX`、证书与私钥加载（支持内存 PEM 字符串或文件路径、加密私钥口令）、CA 链与默认系统信任库、验证模式（`none` / `peer` / `fail_if_no_peer_cert` 或 OpenSSL 常量）、密码套件与 TLS 1.3 ciphersuites 配置、**ALPN**（字符串或字符串列表）、基于 fd 的阻塞/超时 TLS 会话与基于内存 BIO 的自定义传输会话。
- **证书 X.509**：RSA / EC（默认 `prime256v1`）自签名证书生成、CA 签发子证书（支持 SAN DNS/IP 列表、`is_ca`）、证书链/主机名与 IP SAN 校验（`X509_check_host` / `X509_check_ip`）、详细证书信息解析（subject、issuer、CN、有效期、序列号、SHA-1/SHA-256 指纹、公钥类型与位数、是否 CA、SAN 列表、完整 PEM）。
- **非对称密钥**：`key_generate("rsa"|"ec", bits, curve, pass)` 生成密钥对（可导出加密私钥 PEM）、RSA/EC 签名与验签（支持 RSA-PSS 填充 `pss=true`）、RSA 公钥加密/私钥解密（支持 `pkcs1`、`oaep`、PSS 相关填充选项）、ECDH 密钥协商派生共享密钥。
- **哈希与 KDF**：任意 OpenSSL 摘要算法（`sha256`、`sha384`、`sha512`、`sha1`、`md5` 等，大小写不敏感）一次性哈希（hex 或原始 bytes）、增量哈希句柄（`hash_new`/`hash_update`/`hash_final`）、HMAC（hex/bytes）、HKDF（Extract+Expand，可指定 salt/info/输出长度/摘要算法）、PBKDF2-HMAC。
- **对称加密与 AEAD**：`EVP_get_cipherbyname` 支持的任意算法（如 `aes-128-cbc`、`aes-256-cbc`、`aes-256-ctr`、`camellia-256-cbc` 等）加解密与可选 padding；`aes_gcm_encrypt`/`aes_gcm_decrypt`（AES-256-GCM）与通用 `aead_encrypt`/`aead_decrypt`（支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-poly1305` 等），密文末尾自动拼接/校验 16 字节认证 tag，支持 AAD。
- **编码与随机数**：密码学安全随机字节 `rand_bytes`（RAND_bytes）、Base64 编解码、Hex 编解码。

## 安装

### 从官方 xen 源安装（推荐）

```bash
xen add @rxlang/openssl
```

官方源按当前运行平台（`x86_64` / `aarch64` / `armv7` / `x86`）自动下载对应的单平台 `.xe`，`.so` 内已**静态链接 OpenSSL 3.0.15** 并隐藏其导出符号（`-Wl,--exclude-libs,ALL`），目标机器**无需安装 libssl.so 系统库**，也不会与宿主进程的 OpenSSL 符号冲突。

### 从源码构建

依赖：C++17 编译器（`g++`）及 OpenSSL 静态库与头文件（原生架构用系统 `libssl-dev`，交叉架构用 `scripts/build_openssl_cross.sh` 自动下载编译 OpenSSL 3.0.15）。

```bash
git clone https://github.com/rxlang/openssl.git
cd openssl

# 原生当前架构
bash scripts/build.sh

# 四架构交叉编译（交叉架构自动使用 /tmp/ossl-cross/<arch> 下的静态 OpenSSL）
bash scripts/build_openssl_cross.sh aarch64 armv7 x86
bash scripts/build.sh x86_64 aarch64 armv7 x86
```

可用环境变量：
- `OSSL_ROOT`：交叉 OpenSSL 安装根目录（默认 `/tmp/ossl-cross`），其下按 `<arch>/{lib,include}` 组织。
- `OSSL_INC_X86_64` / `OSSL_LIBDIR_X86_64`：显式指定 `x86_64` 的 OpenSSL 头文件目录与 `libssl.a`/`libcrypto.a` 所在目录（默认 `/usr/include` 与 `/usr/lib/x86_64-linux-gnu`）。
- `OPENSSL_VERSION`：`build_openssl_cross.sh` 编译的 OpenSSL 版本（默认 `3.0.15`）。

## 快速上手

### 1. 哈希、HMAC、HKDF、PBKDF2 与 Base64/Hex

```x
import openssl

h = openssl.hash("abc", "sha256")
assert h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

# 增量哈希
st = openssl.hash_new("sha256")
openssl.hash_update(st, "a")
openssl.hash_update(st, "bc")
assert openssl.hash_final(st) == h
openssl.hash_close(st)

mac = openssl.hmac("secret-key", "payload", "sha256")       # hex 字符串
raw_mac = openssl.hmac_bytes("secret-key", "payload")       # bytes

okm = openssl.hkdf("input-key-material", "salt", "context-info", 32, "sha256")
derived = openssl.pbkdf2("password", "salt", 100000, 32, "sha256")

b64 = openssl.base64_encode("hello")     # "aGVsbG8="
assert openssl.base64_decode(b64) == "hello"
assert openssl.hex_decode(openssl.hex_encode("xyz")) == "xyz"
```

### 2. AES-256-GCM / ChaCha20-Poly1305 AEAD 加密（自带完整性认证）

```x
import openssl

key = openssl.rand_bytes(32)
nonce = openssl.rand_bytes(12)
aad = "header-context"

ct = openssl.aes_gcm_encrypt(key, nonce, "机密消息内容", aad)
pt = openssl.aes_gcm_decrypt(key, nonce, ct, aad)
assert pt == "机密消息内容"

# 通用 AEAD：第一个参数是 OpenSSL 算法名，密文尾部包含 16 字节 tag
ct2 = openssl.aead_encrypt("chacha20-poly1305", key, openssl.rand_bytes(12), "data")
```

### 3. RSA 密钥、签名验签与 RSA 加解密

```x
import openssl

kp = openssl.key_generate("rsa", 2048)       # {private_pem, public_pem, type}
sig = openssl.key_sign(kp["private_pem"], "message", "sha256")
assert openssl.key_verify(kp["public_pem"], "message", sig, "sha256") == true

# RSA-PSS 签名
sig_pss = openssl.key_sign(kp["private_pem"], "message", "sha256", true)
assert openssl.key_verify(kp["public_pem"], "message", sig_pss, "sha256", true)

# RSA 公钥加密 / 私钥解密（支持 "pkcs1" 或 "oaep"）
enc = openssl.rsa_encrypt(kp["public_pem"], "top secret", "oaep")
assert openssl.rsa_decrypt(kp["private_pem"], enc, "oaep") == "top secret"
```

### 4. 自签名证书、CA 签发、主机名校验与指纹信息

```x
import openssl

ca = openssl.cert_self_signed("MyRootCA", 365, [], "RSA", 2048, true)      # is_ca=true
srv = openssl.cert_sign_by_ca("localhost", ["localhost", "127.0.0.1"], ca["cert_pem"], ca["key_pem"], 365)

# 用 CA 校验证书链签名 + 域名/IP SAN 匹配
vr = openssl.x509_verify(srv["cert_pem"], ca["cert_pem"], "localhost")
assert vr["ok"] and vr["code"] == 0   # 失败时 vr["ok"] == false，vr["error"] 为 OpenSSL 原因字符串

info = openssl.x509_info(srv["cert_pem"])
assert info["cn"] == "localhost" and "127.0.0.1" in info["sans"]
print("cert sha256 fingerprint:", info["sha256"], "not_after:", info["not_after"])
```

### 5. 基于 socket fd 的 TLS 客户端 / 服务端

配合标准库 socket 或 `fiso.unix_socket` / 任意 fd 使用：

```x
import openssl
import socket

ctx = openssl.ctx_new(false, "TLS1.2")       # ctx_new(server_mode, min_ver, max_ver)
openssl.ctx_load_ca(ctx, "", "")             # 第二参数传 "" 时使用系统默认信任库（也可传 PEM 或 CA 路径）
openssl.ctx_set_verify(ctx, "peer")
openssl.ctx_set_alpn(ctx, ["h2", "http/1.1"])

fd = socket.tcp_connect("example.com", 443)  # 任意已连接的 fd
ssl = openssl.ssl_new(ctx, fd, false, "example.com", ["h2", "http/1.1"])
assert openssl.ssl_handshake(ssl, 10000)
print("TLS version:", openssl.ssl_version(ssl), "cipher:", openssl.ssl_cipher(ssl), "alpn:", openssl.ssl_alpn(ssl))

openssl.ssl_write(ssl, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
data = openssl.ssl_read(ssl, 4096, 5000)
openssl.ssl_shutdown(ssl)
openssl.ssl_close(ssl)
openssl.ctx_close(ctx)
```

### 6. 内存 BIO TLS 会话（自定义传输 / 事件循环 / 隧道）

内存 BIO 模式不绑定任何 socket fd，TLS 密文完全由你通过 `ssl_bio_in` / `ssl_bio_out` 搬运，适合嵌入 WebSocket 隧道、自定义多路复用协议或异步框架：

```x
import openssl

# 客户端与服务端各建一个内存会话（这里演示同进程握手互通；跨进程同理把 bio_out 网络发给对端即可）
sctx = openssl.ctx_new(true, "TLS1.2")
openssl.ctx_load_cert(sctx, cert_pem, key_pem)
cctx = openssl.ctx_new(false, "TLS1.2")
openssl.ctx_load_ca(cctx, ca_pem)
openssl.ctx_set_verify(cctx, "peer")

c = openssl.ssl_mem_new(cctx, false, "localhost")
s = openssl.ssl_mem_new(sctx, true)

# 驱动握手直到双方完成（WANT_READ 时返回 false，搬运密文后再次调用即可）
for i in range(50):
    openssl.ssl_handshake(c)
    c2s = openssl.ssl_bio_out(c)
    if len(c2s) > 0:
        openssl.ssl_bio_in(s, c2s)
    openssl.ssl_handshake(s)
    s2c = openssl.ssl_bio_out(s)
    if len(s2c) > 0:
        openssl.ssl_bio_in(c, s2c)
    if openssl.ssl_is_init_finished(c) and openssl.ssl_is_init_finished(s):
        break

assert openssl.ssl_is_init_finished(c) and openssl.ssl_is_init_finished(s)
openssl.ssl_write(c, "ping over memory BIO")
tls_bytes = openssl.ssl_bio_out(c)        # 取出待发送的 TLS 密文记录
openssl.ssl_bio_in(s, tls_bytes)          # 喂入对端内存 BIO
msg = openssl.ssl_read(s, 1024)
assert msg == "ping over memory BIO"
```

## API 参考（全部为位置参数）

> **返回值约定**：
> - `str` 参数（如 PEM）接受文件路径或 PEM 文本本身：内部自动识别 `"-----BEGIN"` 开头按内存 PEM 解析，否则按文件路径读取（密码除外）。`loadX509Any` 同时支持读取 PEM 文本/路径或 DER bytes。
> - 哈希/签名默认 hex 字符串输出，带 `_bytes` 后缀的接口返回原始 `bytes`；解密、TLS 读与加密类接口返回 `bytes`。
> - 超时参数 `timeout_ms` 单位为毫秒：`-1` 表示不限时；`ssl_read` 超时或内存 BIO 数据不足时返回 `None`，收到对端 `close_notify` 或 EOF 时返回空 `bytes` `b""`。

### 基础编码、随机数与摘要 / KDF

| 函数 | 参数签名 | 返回与说明 |
| --- | --- | --- |
| `version` | `()` | `"0.1.0"` |
| `get_const` | `(name)` | 按名称取常量值（也可直接用模块属性常量） |
| `rand_bytes` | `(n)` | `n` 字节 CSPRNG 随机 `bytes` |
| `base64_encode` / `base64_decode` | `(data)` / `(str)` | Base64 字符串 / 解码后的 `bytes` |
| `hex_encode` / `hex_decode` | `(data)` / `(str)` | 小写 hex 字符串 / 解码后的 `bytes` |
| `hash` / `hash_bytes` | `(data, alg="sha256")` | 摘要 hex 字符串 / 原始摘要 bytes |
| `hash_new` | `(alg="sha256")` | 增量哈希句柄 id |
| `hash_update` | `(h, data)` | 追加数据，返回 true |
| `hash_final` | `(h, as_hex=true)` | 输出 hex 字符串或 bytes |
| `hash_close` | `(h)` | 释放哈希句柄，返回 bool |
| `hmac` / `hmac_bytes` | `(key, data, alg="sha256")` | HMAC hex 字符串 / bytes |
| `hkdf` | `(ikm, salt, info, out_len, alg="sha256")` | HKDF 派生密钥 `bytes` |
| `pbkdf2` | `(password, salt, iterations, key_len, alg="sha256")` | PBKDF2-HMAC 派生密钥 `bytes` |

### 对称加密与 AEAD

| 函数 | 参数签名 | 返回与说明 |
| --- | --- | --- |
| `cipher_encrypt` | `(cipher_name, key, iv, plaintext, padding=true)` | 对称加密（如 `"aes-256-cbc"`、`"aes-128-ctr"`），返回 `bytes` |
| `cipher_decrypt` | `(cipher_name, key, iv, ciphertext, padding=true)` | 对应解密；密钥/数据错误抛 `OSError` |
| `aes_gcm_encrypt` / `aes_gcm_decrypt` | `(key32, nonce12, data, aad="")` | AES-256-GCM 加密返回 `密文+16字节tag`，解密自动验 tag 并返回明文 |
| `aead_encrypt` / `aead_decrypt` | `(alg_name, key, nonce, data, aad="")` | 通用 AEAD（`"aes-256-gcm"`、`"aes-128-gcm"`、`"chacha20-poly1305"` 等），tag 16 字节拼接在末尾 |

### 非对称密钥与签名

| 函数 | 参数签名 | 返回与说明 |
| --- | --- | --- |
| `key_generate` | `(type="rsa", bits=2048, curve="prime256v1", pass="")` | `{private_pem, public_pem, type}`；`type` 支持 `"rsa"`、`"ec"`、`"ed25519"`；`pass` 非空时导出加密的 PKCS#8 私钥 |
| `key_sign` | `(priv_pem, data, alg="sha256", pss=false)` | 签名结果 `bytes`（`pss=true` 使用 RSA-PSS） |
| `key_verify` | `(pub_pem, data, sig, alg="sha256", pss=false)` | 验签通过返回 `true`，不通过返回 `false` |
| `rsa_encrypt` | `(pub_pem, data, pad="pkcs1")` | RSA 公钥加密；`pad` 支持 `"pkcs1"`（默认 PKCS#1 v1.5）与 `"oaep"`（RSA-OAEP） |
| `rsa_decrypt` | `(priv_pem, data, pad="pkcs1")` | RSA 私钥解密（`rsa_encrypt`/`rsa_decrypt` 内部对应 `rsa_crypt_pub`/`rsa_crypt_priv`） |
| `ecdh_derive` | `(priv_pem, peer_pub_pem)` | ECDH 协商派生的共享密钥 `bytes` |

### X.509 证书

| 函数 | 参数签名 | 返回与说明 |
| --- | --- | --- |
| `cert_self_signed` | `(cn, days=365, sans=[], key_type="RSA", bits=2048, is_ca=false, org="")` | 自签名证书 `{cert_pem, key_pem}`；`sans` 支持 DNS 名与 IPv4/IPv6 字符串自动识别 |
| `cert_sign_by_ca` | `(cn, sans, ca_cert_pem, ca_key_pem, days=365, is_ca=false)` | CA 签发子证书 `{cert_pem, key_pem}`（带 SKI/AKI 扩展） |
| `x509_info` | `(cert_pem_or_path)` | `{subject, issuer, cn, not_before, not_after, version, serial, sha256, sha1, pubkey_type, pubkey_bits, bits, is_ca, sans, pem}` |
| `x509_verify` | `(cert_pem, ca_cert_or_bundle, host="")` | 校验证书签名链与（可选）DNS 主机名/IP SAN；返回 `{ok: bool, code: int, error: str}`（`code=0` 表示 `X509_V_OK` 验证通过） |

### SSL_CTX 与 TLS 会话

| 函数 | 参数签名 | 返回与说明 |
| --- | --- | --- |
| `ctx_new` | `(is_server=false, min_ver="TLS1.2", max_ver="")` | SSL_CTX 句柄 id；版本名支持 `"TLS1.2"`、`"TLS1.3"`（也可传 `TLS1_2_VERSION` 等数值对应的字符串名，推荐字符串） |
| `ctx_close` | `(ctx)` | 释放 SSL_CTX 句柄（仍被活动 SSL 会话引用时 OpenSSL 内部引用计数保证安全） |
| `ctx_load_cert` | `(ctx, cert_pem, key_pem, pass="")` | 加载证书链与私钥并做公私钥匹配检查 |
| `ctx_load_ca` | `(ctx, ca_pem_or_path, ca_dir="")` | 加载自定义 CA（PEM 文本/文件）；留空加载系统默认验证路径 |
| `ctx_set_verify` | `(ctx, mode)` | `mode` 为 int 常量（`SSL_VERIFY_NONE`/`SSL_VERIFY_PEER`/...）或字符串 `"none"`/`"peer"`/`"required"`/`"fail_if_no_peer_cert"` |
| `ctx_set_cipher_list` | `(ctx, ciphers)` | 设置 TLS 1.2 及以下密码套件列表（OpenSSL 格式字符串） |
| `ctx_set_ciphersuites` | `(ctx, ciphers)` | 设置 TLS 1.3 密码套件列表（如 `"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"`） |
| `ctx_set_alpn` | `(ctx, protocols)` | 设置 ALPN 列表；参数可传字符串列表 `["h2", "http/1.1"]` 或逗号分隔字符串 `"h2,http/1.1"` |
| `ssl_new` | `(ctx, fd, is_server=false, sni="", alpn=[])` | 在已连接的 fd 上创建 SSL 会话句柄；`sni` 设置服务端名称与主机名校验（客户端）；`alpn` 支持列表或字符串 |
| `ssl_mem_new` | `(ctx, is_server=false, sni="")` | 创建内存 BIO SSL 会话（无 fd），返回句柄 id |
| `ssl_bio_in` | `(ssl, ciphertext)` | 向内存 BIO 输入对端发来的密文字节 |
| `ssl_bio_out` | `(ssl)` | 取出本端产生的待发送密文 `bytes`（已读出的部分不会重复返回） |
| `ssl_handshake` | `(ssl, timeout_ms=30000)` | fd 模式：握手完成返回 `true`（超时抛 `OSError`）；内存 BIO 模式：暂需更多数据返回 `false`，完成返回 `true` |
| `ssl_read` | `(ssl, max_bytes, timeout_ms=-1)` | 解密读取；超时或内存 BIO 数据不足返回 `None`；对端正常关闭返回空 `bytes` |
| `ssl_write` | `(ssl, data, timeout_ms=-1)` | 加密写入，返回写入字节数 |
| `ssl_shutdown` | `(ssl)` | 发送 close_notify 并关闭会话 |
| `ssl_close` | `(ssl)` | 释放 SSL 句柄 |
| `ssl_pending` | `(ssl)` | SSL 内部已解密待读取字节数 |
| `ssl_is_init_finished` | `(ssl)` | 握手是否已完成（bool） |
| `ssl_version` | `(ssl)` | 协商出的版本字符串，如 `"TLSv1.3"` |
| `ssl_cipher` / `ssl_cipher_bits` | `(ssl)` | 当前密码套件名称字符串 / 密钥位数 |
| `ssl_alpn` | `(ssl)` | 协商出的 ALPN 协议字符串（未协商为空串） |
| `ssl_verify_result` | `(ssl)` | 证书验证结果码（`0` 为 `X509_V_OK` 成功） |
| `ssl_peer_cert` | `(ssl)` | 对端证书 PEM 字符串（无则空串） |
| `ssl_peer_cert_chain` | `(ssl)` | 对端完整证书链 PEM 字符串 |

### 导出常量

`SSL_VERIFY_NONE`、`SSL_VERIFY_PEER`、`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`、`TLS1_2_VERSION`、`TLS1_3_VERSION`、`EVP_MAX_MD_SIZE`、`RSA_PKCS1_PADDING`、`RSA_PKCS1_OAEP_PADDING`、`RSA_PKCS1_PSS_PADDING`。

## 测试

```bash
bash scripts/build.sh x86_64
XEN_BIN=/path/to/xen python3 tests/test_openssl.py
```

自举测试会在临时 `X_HOME` 中自动打包并安装本扩展，拉起 `xen` 子进程验证：
1. 哈希 / HMAC / HKDF / PBKDF2 与 Python `hashlib`/`hmac` 标准向量一致；
2. AES-GCM 与 ChaCha20-Poly1305 加解密及篡改检测（篡改密文/AAD 抛出认证失败异常）、CBC 对称加解密、RSA/EC 签名验签与 RSA 加解密、ECDH 与 Python/OpenSSL 互通；
3. 自签名 CA → CA 签发子证书（SAN DNS + IP）→ 证书链与 SAN 主机校验、过期/不受信证书拒绝；
4. **TLS 1.3 + mTLS 双向认证 + ALPN `h2` 协商**（`xen` 客户端与 Python `ssl` 服务端跨进程互操作，以及反向）；
5. **内存 BIO 模式**完整握手、加密数据收发与 close_notify 关闭流程，以及与 Python `ssl.MemoryBIO` 的跨语言 TLS 握手互通。

## CI 与自动发版

`.github/workflows/ci.yml`（GitHub Actions，运行于 `ubuntu-24.04`）：

1. **`xen` 任务**：按固定提交 `aa4d295f6269faba685fb2ce39baa9e43f63b97d` 构建 `rxlang/x-lang` 的 `xen` 二进制，上传 Artifact 供后续任务直接复用。
2. **`build` 四架构矩阵**：`x86_64`、`aarch64`、`armv7`、`x86` 并行编译原生 `.so`。交叉架构自动通过 `scripts/build_openssl_cross.sh` 下载并交叉编译 OpenSSL 3.0.15 静态库（`no-shared no-tests`），并用 `actions/cache@v4` 按版本缓存。每个架构产出 `--single-platform=<arch>` 的单平台 `.xe`。
3. **`x86_64` 测试任务**：自动安装依赖、编译并执行 `tests/test_openssl.py`。
4. **`release` 任务（仅 `v*` tag 触发）**：下载四平台 `.xe` 与原始 `.so`，额外打出四合一 `-all.xe`，创建/更新 GitHub Release 并上传 5 个 `.xe` 附件；随后生成 `platform/url/sha256/size` JSON，执行 `xen publish --scope rxlang --republish --urls-json ...` 发布到官方源。
   - 需在仓库 `Settings → Secrets and variables → Actions` 配置 `XEN_REGISTRY_TOKEN`（已配置为绑定官方 scope `rxlang` 的发布 token）。

## License

MIT — 见 [LICENSE](LICENSE)。
