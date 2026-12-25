#!/usr/bin/env python3
"""openssl 原生库全功能测试：与 Python hashlib/hmac/ssl 对拍 + 跨进程 TLS 1.3 / mTLS / 内存 BIO。"""
import base64
import hashlib
import hmac
import os
import platform
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time

XEN = os.environ.get("XEN_BIN") or shutil.which("xen") or "/workspace/x-lang/build/native/xen"
PKG_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ARCH = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64",
        "armv7l": "armv7", "i686": "x86", "i386": "x86"}.get(platform.machine(), "x86_64")


def _bootstrap_xhome():
    so = os.path.join(PKG_DIR, ".c++", ARCH, "openssl.so")
    if not os.path.isfile(so):
        subprocess.run(["bash", os.path.join(PKG_DIR, "scripts", "build.sh"), ARCH], check=True)
    xh = tempfile.mkdtemp(prefix="ossl_xhome_")
    env = dict(os.environ, X_HOME=xh)
    xe = os.path.join(xh, "openssl.xe")
    subprocess.run([XEN, "pack", PKG_DIR, f"--single-platform={ARCH}", "-o", xe],
                   env=env, check=True, capture_output=True, text=True, timeout=120)
    subprocess.run([XEN, "install", xe], env=env, check=True, capture_output=True, text=True, timeout=120)
    return xh


X_HOME = _bootstrap_xhome()
work = tempfile.mkdtemp(prefix="ossl_test_")
env_base = dict(os.environ, X_HOME=X_HOME)
import re as _re
_NAMES = ["SSL_VERIFY_FAIL_IF_NO_PEER_CERT", "RSA_PKCS1_OAEP_PADDING", "RSA_PKCS1_PSS_PADDING", "ssl_is_init_finished", "ctx_set_ciphersuites", "ssl_peer_cert_chain", "ctx_set_cipher_list", "RSA_PKCS1_PADDING", "ssl_verify_result", "cert_self_signed", "ssl_cipher_bits", "aes_gcm_encrypt", "cert_sign_by_ca", "aes_gcm_decrypt", "EVP_MAX_MD_SIZE", "SSL_VERIFY_PEER", "SSL_VERIFY_NONE", "TLS1_3_VERSION", "ctx_set_verify", "cipher_encrypt", "TLS1_2_VERSION", "cipher_decrypt", "base64_decode", "ctx_load_cert", "ssl_peer_cert", "base64_encode", "ssl_handshake", "ctx_set_alpn", "ssl_shutdown", "key_generate", "aead_encrypt", "aead_decrypt", "ssl_bio_out", "rsa_decrypt", "ssl_pending", "ssl_version", "ctx_load_ca", "ecdh_derive", "rsa_encrypt", "x509_verify", "hash_update", "ssl_mem_new", "hmac_bytes", "ssl_cipher", "rand_bytes", "key_verify", "hash_final", "hash_bytes", "hex_decode", "ssl_bio_in", "hex_encode", "hash_close", "ctx_close", "x509_info", "ssl_write", "get_const", "ssl_close", "hash_new", "ssl_alpn", "key_sign", "ssl_read", "ssl_new", "ctx_new", "version", "pbkdf2", "hmac", "hkdf", "hash"]
_PAT = _re.compile(r"(?<![.A-Za-z0-9_])(" + "|".join(_NAMES) + r")(?![A-Za-z0-9_])")
def _qual(src):
    return _PAT.sub(r"openssl.\1", src)


def run_x(name, body, extra_env=None, pass_fds=()):
    p = os.path.join(work, name + ".x")
    with open(p, "w", encoding="utf-8") as f:
        f.write("import openssl\n" + _qual(body))
    e = dict(env_base)
    if extra_env:
        e.update({k: str(v) for k, v in extra_env.items()})
    return subprocess.Popen([XEN, "run", p], env=e, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, pass_fds=pass_fds)


def sync_run(name, body, extra_env=None):
    p = run_x(name, body, extra_env)
    out, err = p.communicate(timeout=60)
    if p.returncode != 0:
        raise AssertionError(f"{name} failed rc={p.returncode}\nstdout:\n{out}\nstderr:\n{err}")
    return out.strip()


try:
    # 1. 与 Python hashlib/hmac/base64 对拍
    raw = os.urandom(4097)
    hex_raw = raw.hex()
    exp = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha512": hashlib.sha512(raw).hexdigest(),
        "md5": hashlib.md5(raw).hexdigest(),
        "sha1": hashlib.sha1(raw).hexdigest(),
        "sha3_256": hashlib.sha3_256(raw).hexdigest(),
    }
    key = os.urandom(64)
    exp_hmac = hmac.new(key, raw, hashlib.sha256).hexdigest()
    out = sync_run("hash", f"""
import hex_util_unused_placeholder
""".replace("import hex_util_unused_placeholder\n", "") + f"""
raw = hex_decode("{hex_raw}")
assert hash(raw, "sha256") == "{exp['sha256']}"
assert hash(raw, "sha512") == "{exp['sha512']}"
assert hash(raw, "md5") == "{exp['md5']}"
assert hash(raw, "sha1") == "{exp['sha1']}"
assert hash(raw, "sha3-256") == "{exp['sha3_256']}"
assert hmac(hex_decode("{key.hex()}"), raw, "sha256") == "{exp_hmac}"
assert hex_encode(raw) == "{hex_raw}"
assert base64_decode(base64_encode(raw)) == raw
assert hex_encode(base64_decode(base64_encode(raw))) == "{hex_raw}"

h = hash_new("sha256")
hash_update(h, hex_decode("{raw[:1000].hex()}"))
hash_update(h, hex_decode("{raw[1000:].hex()}"))
assert hash_final(h) == "{exp['sha256']}"
hash_close(h)

pb = pbkdf2("password", "salt", 1000, 32, "sha256")
import hashlib as _hl
""".replace("import hashlib as _hl\n", "") + f"""
exp_pb = hex_decode("{hashlib.pbkdf2_hmac('sha256', b'password', b'salt', 1000, 32).hex()}")
assert pb == exp_pb
hk = hkdf(raw, "salt123", "ctx-info", 42, "sha256")
assert len(hk) == 42
print("HASH OK")
""")
    assert "HASH OK" in out
    print("[PASS] 哈希/HMAC/PBKDF2/增量哈希/base64/hex 与 Python 对拍")

    # 2. 对称加密与 AEAD
    out = sync_run("aead", """
key = rand_bytes(32)
nonce = rand_bytes(12)
pt = hex_decode("00112233aaff80fedcba9876543210")
ct = aes_gcm_encrypt(key, nonce, pt, "aad")
pt2 = aes_gcm_decrypt(key, nonce, ct, "aad")
assert pt2 == pt
tampered = hex_decode(hex_encode(ct)[:-2] + ("00" if hex_encode(ct)[-2:] != "00" else "ff"))
bad = false
try:
    aes_gcm_decrypt(key, nonce, tampered, "aad")
except OSError as e:
    bad = true
assert bad

# AES-256-CBC 往返
ckey = rand_bytes(32)
iv = rand_bytes(16)
data = "hello world"
ct2 = cipher_encrypt("aes-256-cbc", ckey, iv, data)
pt3 = cipher_decrypt("aes-256-cbc", ckey, iv, ct2)
assert pt3.decode() == "hello world"
# ChaCha20-Poly1305
c20k = rand_bytes(32)
c20n = rand_bytes(12)
c20ct = aead_encrypt("chacha20-poly1305", c20k, c20n, data, "")
assert aead_decrypt("chacha20-poly1305", c20k, c20n, c20ct, "").decode() == "hello world"
print("AEAD OK")
""")
    # 注：字符串 .encode() 在 x 是否存在未验证，上面若失败改用 hex
    assert "AEAD OK" in out, out
    print("[PASS] AES-GCM 认证加密/防篡改 + AES-CBC + ChaCha20-Poly1305")

    # 3. RSA / EC / Ed25519 / ECDH
    out = sync_run("pkey", """
rsa = key_generate("rsa", 2048)
assert len(rsa["private_pem"]) > 0 and len(rsa["public_pem"]) > 0
msg = "sign me"
sig = key_sign(rsa["private_pem"], msg, "sha256")
assert key_verify(rsa["public_pem"], msg, sig, "sha256")
assert not key_verify(rsa["public_pem"], "sign mE", sig, "sha256")
pss_sig = key_sign(rsa["private_pem"], msg, "sha256", true)
assert key_verify(rsa["public_pem"], msg, pss_sig, "sha256", true)
enc = rsa_encrypt(rsa["public_pem"], "secret payload")
assert rsa_decrypt(rsa["private_pem"], enc).decode() == "secret payload"
enc_oaep = rsa_encrypt(rsa["public_pem"], "oaep secret", "oaep")
assert rsa_decrypt(rsa["private_pem"], enc_oaep, "oaep").decode() == "oaep secret"

ec = key_generate("ec", 256, "prime256v1")
esig = key_sign(ec["private_pem"], msg, "sha256")
assert key_verify(ec["public_pem"], msg, esig, "sha256")

ed = key_generate("ed25519")
esig2 = key_sign(ed["private_pem"], msg, "")
assert key_verify(ed["public_pem"], msg, esig2, "")

ec2 = key_generate("ec", 256)
s1 = ecdh_derive(ec["private_pem"], ec2["public_pem"])
s2 = ecdh_derive(ec2["private_pem"], ec["public_pem"])
assert s1 == s2 and len(s1) == 32
print("PKEY OK")
""")
    assert "PKEY OK" in out, out
    print("[PASS] RSA(PKCS1/PSS/OAEP)/EC/Ed25519 签名与 ECDH")

    # 4. 证书签发、详情与链/域名验证
    cert_dir = work
    out = sync_run("cert", f"""
root = cert_self_signed("RootTestCA", 365, ["localhost", "127.0.0.1"], "RSA", 2048, true, "TestOrg")
leaf = cert_sign_by_ca("localhost", ["localhost", "127.0.0.1"], root["cert_pem"], root["key_pem"], 180, false)
info = x509_info(leaf["cert_pem"])
assert info["cn"] == "localhost" and info["is_ca"] == false
assert "localhost" in info["sans"] and "127.0.0.1" in info["sans"]
assert len(info["sha256"]) == 64
v1 = x509_verify(leaf["cert_pem"], root["cert_pem"], "localhost")
assert v1["ok"]
v2 = x509_verify(leaf["cert_pem"], root["cert_pem"], "127.0.0.1")
assert v2["ok"]
v3 = x509_verify(leaf["cert_pem"], root["cert_pem"], "evil.example.com")
assert not v3["ok"]
print("CERT BEGIN")
print(root["cert_pem"])
print(root["key_pem"])
print(leaf["cert_pem"])
print(leaf["key_pem"])
print("CERT END")
""")
    import re as _re2
    marker_out = out
    pems = _re2.findall(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", marker_out, _re2.S)
    assert len(pems) == 4, f"expected 4 PEM blocks, got {len(pems)}"
    for fn, pem in zip(["root.crt", "root.key", "leaf.crt", "leaf.key"], pems):
        open(f"{cert_dir}/{fn}", "w").write(pem + "\n")
    print("[PASS] X509 自签根 CA、CA 签发证书、SAN/链/主机名校验")

    # 5. 双进程 TLS 1.3 mTLS（通过 Python 创建的已连接 socketpair fd）
    c_sock, s_sock = socket.socketpair()
    clp = run_x("tls_client", f"""
fd = {c_sock.fileno()}
ctx = ctx_new(false, "TLS1.2")
ctx_load_ca(ctx, "{cert_dir}/root.crt")
ctx_set_verify(ctx, "peer")
ctx_load_cert(ctx, "{cert_dir}/leaf.crt", "{cert_dir}/leaf.key")
ctx_set_alpn(ctx, ["h2", "http/1.1"])
ssl = ssl_new(ctx, fd, false, "localhost")
assert ssl_handshake(ssl, 10000)
assert ssl_version(ssl) == "TLSv1.3"
assert ssl_alpn(ssl) == "h2"
vr = ssl_verify_result(ssl)
assert vr["ok"]
srv_cert = ssl_peer_cert(ssl)
assert srv_cert["cn"] == "localhost"
assert ssl_cipher_bits(ssl) >= 128
pat = "{bytes(range(256)).hex()}" * 128
fiso_msg = hex_decode(pat)
assert len(fiso_msg) == 32768
ssl_write(ssl, fiso_msg)
n = 0
buf = []
while n < 32768:
    b = ssl_read(ssl, 32768 - n, 10000)
    assert b != None and len(b) > 0
    for x in list(b):
        buf.append(x)
    n = len(buf)
assert len(buf) == 32768
for i in range(32768):
    assert buf[i] == fiso_msg[i]
ssl_shutdown(ssl)
ssl_close(ssl)
ctx_close(ctx)
print("TLS CLIENT OK")
""", pass_fds=(c_sock.fileno(),))
    ssp = run_x("tls_server", f"""
fd = {s_sock.fileno()}
ctx = ctx_new(true, "TLS1.2")
ctx_load_cert(ctx, "{cert_dir}/leaf.crt", "{cert_dir}/leaf.key")
ctx_load_ca(ctx, "{cert_dir}/root.crt")
ctx_set_alpn(ctx, ["h2", "http/1.1"])
ctx_set_verify(ctx, 3)
ssl = ssl_new(ctx, fd, true)
assert ssl_handshake(ssl, 10000)
assert ssl_version(ssl) == "TLSv1.3"
assert ssl_alpn(ssl) == "h2"
cli_cert = ssl_peer_cert(ssl)
assert cli_cert != None and cli_cert["cn"] == "localhost"
total = 0
while total < 32768:
    chunk = ssl_read(ssl, 32768 - total, 10000)
    assert chunk != None and len(chunk) > 0
    total = total + len(chunk)
    ssl_write(ssl, chunk)
assert total == 32768
ssl_shutdown(ssl)
ssl_close(ssl)
ctx_close(ctx)
print("TLS SERVER OK")
""", pass_fds=(s_sock.fileno(),))
    os.close(c_sock.fileno())
    os.close(s_sock.fileno())
    co, ce = clp.communicate(timeout=40)
    so, se = ssp.communicate(timeout=40)
    assert clp.returncode == 0 and ssp.returncode == 0, f"client rc={clp.returncode}\n{co}\n{ce}\n--- SERVER ---\n{so}\n{se}"
    assert ssp.returncode == 0, f"server rc={ssp.returncode}\n{so}\n{se}"
    print("[PASS] 跨进程 TLS 1.3 双向认证 mTLS + ALPN h2 + 32768B 二进制加密传输")

    # 6. 内存 BIO TLS（在单进程内用两条 SSL 会话互相喂密文，跑通 TLS 握手与加密流）
    out = sync_run("membio", f"""
cctx = ctx_new(false, "TLS1.2")
sctx = ctx_new(true, "TLS1.2")
ctx_load_cert(sctx, "{cert_dir}/leaf.crt", "{cert_dir}/leaf.key")
ctx_load_ca(cctx, "{cert_dir}/root.crt")
ctx_set_verify(cctx, "peer")
cs = ssl_mem_new(cctx, false, "localhost")
ss = ssl_mem_new(sctx, true)

def pump():
    a = ssl_bio_out(cs)
    if len(a) > 0:
        ssl_bio_in(ss, a)
    b = ssl_bio_out(ss)
    if len(b) > 0:
        ssl_bio_in(cs, b)

for i in range(200):
    c_ok = ssl_handshake(cs)
    pump()
    s_ok = ssl_handshake(ss)
    pump()
    if c_ok and s_ok:
        break
assert ssl_is_init_finished(cs) and ssl_is_init_finished(ss)
assert ssl_verify_result(cs)["ok"]
ssl_write(cs, "over-memory-bio")
pump()
got = ssl_read(ss, 100, 1000)
assert got.decode() == "over-memory-bio"
print("MEM BIO OK")
""")
    assert "MEM BIO OK" in out, out
    print("[PASS] 内存 BIO TLS 握手与加密传输（可用于任意非 socket 传输层）")

    print("\nALL OPENSSL TESTS PASSED")
finally:
    shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(X_HOME, ignore_errors=True)
