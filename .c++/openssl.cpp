// openssl.cpp - x-lang OpenSSL 原生包装库（纯 C++17，静态链接 OpenSSL，零运行时外部库依赖）
// 覆盖：
//  - TLS/SSL_CTX/SSL 会话（证书/CA 文件或内存 PEM、SNI、ALPN、协议与密码套件配置、超时握手/读写）
//    同时支持「直接包裹 socket fd」与「内存 BIO 对」（任意传输层可跑 TLS）。
//  - 证书工具：自签名证书/CA 签名签发、X509 详情解析（主题/SAN/有效期/序列号/指纹/PEM）、证书链与主机名校验。
//  - 密钥与签名：RSA/EC 密钥生成、私钥签名/公钥验签（含 RSA-PSS）、RSA 公钥加密/私钥解密、ECDH 共享密钥。
//  - 摘要与 MAC：多算法一次性与增量哈希、HMAC、HKDF、PBKDF2。
//  - 对称加密：CBC/CTR 等通用 cipher + AES-GCM / ChaCha20-Poly1305 AEAD（返回 ct||tag 与认证解密）。
//  - 其它：安全随机数、base64、hex。
#include "xwrap.hpp"

#include <arpa/inet.h>
#include <openssl/aes.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/buffer.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <mutex>
#include <set>
#include <signal.h>

namespace {

using namespace xw;

// ---------------- OpenSSL RAII 与错误栈 ----------------
struct BioDeleter { void operator()(BIO* p) const { if (p) BIO_free(p); } };
struct PkeyDeleter { void operator()(EVP_PKEY* p) const { if (p) EVP_PKEY_free(p); } };
struct PkeyCtxDeleter { void operator()(EVP_PKEY_CTX* p) const { if (p) EVP_PKEY_CTX_free(p); } };
struct X509Deleter { void operator()(X509* p) const { if (p) X509_free(p); } };
struct X509CtxDeleter { void operator()(X509_STORE_CTX* p) const { if (p) X509_STORE_CTX_free(p); } };
struct MdCtxDeleter { void operator()(EVP_MD_CTX* p) const { if (p) EVP_MD_CTX_free(p); } };
struct CipherCtxDeleter { void operator()(EVP_CIPHER_CTX* p) const { if (p) EVP_CIPHER_CTX_free(p); } };

using UniqueBio = std::unique_ptr<BIO, BioDeleter>;
using UniquePkey = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using UniquePkeyCtx = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;
using UniqueX509 = std::unique_ptr<X509, X509Deleter>;
using UniqueMdCtx = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;
using UniqueCipherCtx = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;

std::string drainSslErrors(const std::string& prefix) {
    std::string msg = prefix;
    unsigned long e;
    int first = 1;
    while ((e = ERR_get_error()) != 0) {
        const char* rs = ERR_reason_error_string(e);
        if (!first) msg += "; ";
        msg += "SSL error " + std::to_string(e);
        if (rs) { msg += ": "; msg += rs; }
        first = 0;
    }
    if (first) msg += " (openssl failed)";
    return msg;
}

[[noreturn]] void failSsl(const std::string& prefix) {
    fail("OSError", drainSslErrors(prefix));
}

std::string bioToString(BIO* b) {
    char* data = nullptr;
    long n = BIO_get_mem_data(b, &data);
    return (data && n > 0) ? std::string(data, (size_t)n) : std::string();
}

// 若 s 像 PEM 文本则直接用，否则按文件路径读取
bool looksPem(const std::string& s) { return s.find("-----BEGIN") != std::string::npos; }

std::string readTextOrFile(const std::string& s) {
    if (looksPem(s)) return s;
    FILE* f = fopen(s.c_str(), "rb");
    if (!f) failOSError("打开文件 " + s);
    std::string out;
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
    fclose(f);
    return out;
}

UniquePkey loadPkey(const std::string& src, bool isPriv, const std::string& pass = "") {
    std::string text = readTextOrFile(src);
    UniqueBio bio(BIO_new_mem_buf(text.data(), (int)text.size()));
    if (!bio) failSsl("BIO_new_mem_buf");
    if (isPriv) {
        EVP_PKEY* p = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr,
                                              const_cast<char*>(pass.c_str()));
        if (!p) failSsl("PEM_read_bio_PrivateKey");
        return UniquePkey(p);
    }
    EVP_PKEY* p = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    if (p) return UniquePkey(p);
    BIO_reset(bio.get());
    ERR_clear_error();
    X509* x = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (!x) failSsl("读取公钥/证书");
    EVP_PKEY* pk = X509_get_pubkey(x);
    X509_free(x);
    if (!pk) failSsl("X509_get_pubkey");
    return UniquePkey(pk);
}

const EVP_MD* findMd(const std::string& alg) {
    std::string a = alg;
    if (a == "sha-256") a = "sha256";
    if (a == "sha-1") a = "sha1";
    if (a == "sha-512") a = "sha512";
    const EVP_MD* md = EVP_get_digestbyname(a.c_str());
    if (!md) md = EVP_get_digestbyname(alg.c_str());
    if (!md) fail("ValueError", "未知摘要算法: " + alg);
    return md;
}

std::string hexOf(const unsigned char* p, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { s.push_back(hx[(p[i] >> 4) & 0xf]); s.push_back(hx[p[i] & 0xf]); }
    return s;
}

std::string hexOf(const std::string& bytes) {
    return hexOf((const unsigned char*)bytes.data(), bytes.size());
}

void setVerifyHost(SSL* ssl, const std::string& host) {
    if (host.empty()) return;
    unsigned char ipb[16];
    if (inet_pton(AF_INET, host.c_str(), ipb) == 1 || inet_pton(AF_INET6, host.c_str(), ipb) == 1) {
        X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str());
    } else {
        X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set1_host(param, host.c_str(), host.size());
    }
}

// ---------------- 常量 ----------------
XW_FN(fn_get_const)
    need(argc, 1, "get_const");
    std::string k = toStr(args[0]);
    static const std::unordered_map<std::string, int64_t> m = {
        {"SSL_VERIFY_NONE", SSL_VERIFY_NONE}, {"SSL_VERIFY_PEER", SSL_VERIFY_PEER},
        {"SSL_VERIFY_FAIL_IF_NO_PEER_CERT", SSL_VERIFY_FAIL_IF_NO_PEER_CERT},
        {"TLS1_2_VERSION", TLS1_2_VERSION}, {"TLS1_3_VERSION", TLS1_3_VERSION},
        {"EVP_MAX_MD_SIZE", EVP_MAX_MD_SIZE}, {"RSA_PKCS1_PADDING", RSA_PKCS1_PADDING},
        {"RSA_PKCS1_OAEP_PADDING", RSA_PKCS1_OAEP_PADDING}, {"RSA_PKCS1_PSS_PADDING", RSA_PKCS1_PSS_PADDING},
    };
    auto it = m.find(k);
    if (it != m.end()) return retInt(it->second);
    fail("KeyError", "未知 openssl 常量: " + k);
XW_END

XW_FN(fn_version)
    return retStr(OpenSSL_version(OPENSSL_VERSION));
XW_END

XW_FN(fn_rand_bytes)
    need(argc, 1, "rand_bytes");
    int n = (int)toInt(args[0]);
    if (n < 0 || n > 64 * 1024 * 1024) fail("ValueError", "rand_bytes 长度非法");
    std::string out((size_t)n, '\0');
    if (n > 0 && RAND_bytes((unsigned char*)out.data(), n) != 1) failSsl("RAND_bytes");
    return retBytes(out);
XW_END

XW_FN(fn_base64_encode)
    need(argc, 1, "base64_encode");
    std::string in = toBytes(args[0]);
    std::vector<unsigned char> out(4 * ((in.size() + 2) / 3) + 4);
    int n = EVP_EncodeBlock(out.data(), (const unsigned char*)in.data(), (int)in.size());
    if (n < 0) failSsl("EVP_EncodeBlock");
    return retStr(std::string((char*)out.data(), (size_t)n));
XW_END

XW_FN(fn_base64_decode)
    need(argc, 1, "base64_decode");
    std::string s = toStr(args[0]);
    std::string clean;
    for (char c : s) {
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        if (c == '-') clean.push_back('+');
        else if (c == '_') clean.push_back('/');
        else clean.push_back(c);
    }
    size_t pad = (4 - clean.size() % 4) % 4;
    clean.append(pad, '=');
    std::vector<unsigned char> out(clean.size() * 3 / 4 + 4);
    int n = EVP_DecodeBlock(out.data(), (const unsigned char*)clean.data(), (int)clean.size());
    if (n < 0) fail("ValueError", "非法 base64 文本");
    size_t realLen = (size_t)n;
    size_t trailEq = 0;
    for (auto it = clean.rbegin(); it != clean.rend() && *it == '='; ++it) trailEq++;
    if (trailEq <= realLen) realLen -= trailEq;
    return retBytes(out.data(), realLen);
XW_END

XW_FN(fn_hex_encode)
    need(argc, 1, "hex_encode");
    return retStr(hexOf(toBytes(args[0])));
XW_END

XW_FN(fn_hex_decode)
    need(argc, 1, "hex_decode");
    std::string s = toStr(args[0]);
    std::string clean;
    for (char c : s) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == ':') continue;
        if (clean.size() == 0 && c == '0' && clean.size() < s.size()) { /* 处理 0x 前缀 */ }
        clean.push_back(c);
    }
    if (clean.size() >= 2 && clean[0] == '0' && (clean[1] == 'x' || clean[1] == 'X')) clean = clean.substr(2);
    if (clean.size() % 2 != 0) fail("ValueError", "hex 字符串长度须为偶数");
    std::string out;
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        auto hv = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int h = hv(clean[i]), l = hv(clean[i + 1]);
        if (h < 0 || l < 0) fail("ValueError", "非法 hex 字符");
        out.push_back((char)((h << 4) | l));
    }
    return retBytes(out);
XW_END

// ---------------- 哈希 / HMAC / KDF ----------------
XW_FN(fn_hash_bytes)
    need(argc, 1, "hash_bytes");
    std::string data = toBytes(args[0]);
    std::string alg = optStr(args, argc, 1, "sha256");
    const EVP_MD* md = findMd(alg);
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int olen = 0;
    if (EVP_Digest(data.data(), data.size(), out, &olen, md, nullptr) != 1) failSsl("EVP_Digest");
    return retBytes(out, olen);
XW_END

XW_FN(fn_hash)
    need(argc, 1, "hash");
    std::string data = toBytes(args[0]);
    std::string alg = optStr(args, argc, 1, "sha256");
    const EVP_MD* md = findMd(alg);
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int olen = 0;
    if (EVP_Digest(data.data(), data.size(), out, &olen, md, nullptr) != 1) failSsl("EVP_Digest");
    return retStr(hexOf(out, olen));
XW_END

struct HashState : HandleBase {
    EVP_MD_CTX* ctx = nullptr;
    const EVP_MD* md = nullptr;
    ~HashState() override { if (ctx) EVP_MD_CTX_free(ctx); }
};
HandleTable g_hashTable;

XW_FN(fn_hash_new)
    std::string alg = optStr(args, argc, 0, "sha256");
    const EVP_MD* md = findMd(alg);
    auto st = std::make_shared<HashState>();
    st->md = md;
    st->ctx = EVP_MD_CTX_new();
    if (!st->ctx || EVP_DigestInit_ex(st->ctx, md, nullptr) != 1) failSsl("EVP_DigestInit_ex");
    return retInt(g_hashTable.add(st));
XW_END

XW_FN(fn_hash_update)
    need(argc, 2, "hash_update");
    auto st = g_hashTable.getAs<HashState>(toInt(args[0]), "hash");
    std::string data = toBytes(args[1]);
    if (EVP_DigestUpdate(st->ctx, data.data(), data.size()) != 1) failSsl("EVP_DigestUpdate");
    return retBool(true);
XW_END

XW_FN(fn_hash_final)
    need(argc, 1, "hash_final");
    auto st = g_hashTable.getAs<HashState>(toInt(args[0]), "hash");
    bool asHex = optBool(args, argc, 1, true);
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int olen = 0;
    if (EVP_DigestFinal_ex(st->ctx, out, &olen) != 1) failSsl("EVP_DigestFinal_ex");
    EVP_DigestInit_ex(st->ctx, st->md, nullptr); // 重置允许继续累积下一段
    return asHex ? retStr(hexOf(out, olen)) : retBytes(out, olen);
XW_END

XW_FN(fn_hash_close)
    need(argc, 1, "hash_close");
    return retBool(g_hashTable.remove(toInt(args[0])));
XW_END

std::string doHmac(const std::string& key, const std::string& data, const std::string& alg) {
    const EVP_MD* md = findMd(alg);
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int olen = 0;
    if (!HMAC(md, key.data(), (int)key.size(), (const unsigned char*)data.data(), data.size(), out, &olen))
        failSsl("HMAC");
    return std::string((char*)out, (size_t)olen);
}

XW_FN(fn_hmac)
    need(argc, 2, "hmac");
    return retStr(hexOf(doHmac(toBytes(args[0]), toBytes(args[1]), optStr(args, argc, 2, "sha256"))));
XW_END

XW_FN(fn_hmac_bytes)
    need(argc, 2, "hmac_bytes");
    return retBytes(doHmac(toBytes(args[0]), toBytes(args[1]), optStr(args, argc, 2, "sha256")));
XW_END

XW_FN(fn_hkdf)
    need(argc, 4, "hkdf");
    std::string ikm = toBytes(args[0]);
    std::string salt = toBytes(args[1]);
    std::string info = toBytes(args[2]);
    size_t outLen = (size_t)toInt(args[3]);
    std::string alg = optStr(args, argc, 4, "sha256");
    if (outLen > 1 << 20) fail("ValueError", "hkdf 长度上限 1MB");
    const EVP_MD* md = findMd(alg);
    UniquePkeyCtx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1) failSsl("hkdf init");
    if (EVP_PKEY_CTX_set_hkdf_md(ctx.get(), md) != 1) failSsl("hkdf md");
    if (!salt.empty() && EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), (const unsigned char*)salt.data(), (int)salt.size()) != 1)
        failSsl("hkdf salt");
    if (EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), (const unsigned char*)ikm.data(), (int)ikm.size()) != 1)
        failSsl("hkdf key");
    if (!info.empty() && EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), (const unsigned char*)info.data(), (int)info.size()) != 1)
        failSsl("hkdf info");
    std::string out(outLen, '\0');
    if (EVP_PKEY_derive(ctx.get(), (unsigned char*)out.data(), &outLen) != 1) failSsl("hkdf derive");
    return retBytes(out.data(), outLen);
XW_END

XW_FN(fn_pbkdf2)
    need(argc, 4, "pbkdf2");
    std::string pw = toBytes(args[0]);
    std::string salt = toBytes(args[1]);
    int64_t iter = toInt(args[2]);
    size_t klen = (size_t)toInt(args[3]);
    std::string alg = optStr(args, argc, 4, "sha256");
    const EVP_MD* md = findMd(alg);
    if (iter <= 0 || klen == 0 || klen > 65536) fail("ValueError", "pbkdf2 参数非法");
    std::string out(klen, '\0');
    if (PKCS5_PBKDF2_HMAC(pw.data(), (int)pw.size(), (const unsigned char*)salt.data(), (int)salt.size(),
                          (int)iter, md, (int)klen, (unsigned char*)out.data()) != 1)
        failSsl("PKCS5_PBKDF2_HMAC");
    return retBytes(out);
XW_END

// ---------------- 对称加密 / AEAD ----------------
std::string cipherCrypt(const std::string& alg, const std::string& key, const std::string& iv,
                        const std::string& data, bool enc, bool padding) {
    const EVP_CIPHER* c = EVP_get_cipherbyname(alg.c_str());
    if (!c) fail("ValueError", "未知对称加密算法: " + alg);
    UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx || EVP_CipherInit_ex(ctx.get(), c, nullptr, (const unsigned char*)key.data(),
                                  (const unsigned char*)iv.data(), enc ? 1 : 0) != 1)
        failSsl("EVP_CipherInit_ex (检查密钥/IV长度)");
    EVP_CIPHER_CTX_set_padding(ctx.get(), padding ? 1 : 0);
    int bs = EVP_CIPHER_block_size(c);
    std::string out(data.size() + (size_t)(bs > 0 ? bs : 16) + 32, '\0');
    int n1 = 0, n2 = 0;
    if (EVP_CipherUpdate(ctx.get(), (unsigned char*)out.data(), &n1,
                         (const unsigned char*)data.data(), (int)data.size()) != 1)
        failSsl("EVP_CipherUpdate");
    if (EVP_CipherFinal_ex(ctx.get(), (unsigned char*)out.data() + n1, &n2) != 1)
        failSsl(enc ? "EVP_CipherFinal_ex" : "解密失败（密钥错误、数据损坏或 padding 无效）");
    out.resize((size_t)(n1 + n2));
    return out;
}

XW_FN(fn_cipher_encrypt)
    need(argc, 4, "cipher_encrypt");
    return retBytes(cipherCrypt(toStr(args[0]), toBytes(args[1]), toBytes(args[2]),
                                toBytes(args[3]), true, optBool(args, argc, 4, true)));
XW_END

XW_FN(fn_cipher_decrypt)
    need(argc, 4, "cipher_decrypt");
    return retBytes(cipherCrypt(toStr(args[0]), toBytes(args[1]), toBytes(args[2]),
                                toBytes(args[3]), false, optBool(args, argc, 4, true)));
XW_END

std::string aeadCrypt(const std::string& alg, const std::string& key, const std::string& nonce,
                      const std::string& in, const std::string& aad, bool enc, int tagLen = 16) {
    const EVP_CIPHER* c = EVP_get_cipherbyname(alg.c_str());
    if (!c) fail("ValueError", "未知 AEAD 算法: " + alg);
    UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) failSsl("EVP_CIPHER_CTX_new");
    if (EVP_CipherInit_ex(ctx.get(), c, nullptr, nullptr, nullptr, enc ? 1 : 0) != 1) failSsl("AEAD init");
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, (int)nonce.size(), nullptr) != 1)
        failSsl("AEAD SET_IVLEN");
    if (EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, (const unsigned char*)key.data(),
                          (const unsigned char*)nonce.data(), enc ? 1 : 0) != 1) failSsl("AEAD key/iv");
    int len = 0;
    if (!aad.empty() && EVP_CipherUpdate(ctx.get(), nullptr, &len,
                                         (const unsigned char*)aad.data(), (int)aad.size()) != 1)
        failSsl("AEAD aad");
    size_t tagPos = (tagLen > 0 ? (size_t)tagLen : 16);
    if (enc) {
        std::string out(in.size() + 32, '\0');
        if (EVP_CipherUpdate(ctx.get(), (unsigned char*)out.data(), &len,
                             (const unsigned char*)in.data(), (int)in.size()) != 1) failSsl("AEAD enc update");
        int ctLen = len;
        if (EVP_CipherFinal_ex(ctx.get(), (unsigned char*)out.data() + ctLen, &len) != 1) failSsl("AEAD enc final");
        ctLen += len;
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, (int)tagPos, out.data() + ctLen) != 1)
            failSsl("AEAD GET_TAG");
        out.resize((size_t)ctLen + tagPos);
        return out;
    } else {
        if (in.size() < tagPos) fail("ValueError", "AEAD 密文长度小于 tag 长度");
        size_t ctLen = in.size() - tagPos;
        std::string out(ctLen + 16, '\0');
        // SET_TAG 的指针需非 const unsigned char*
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, (int)tagPos,
                                (void*)(in.data() + ctLen)) != 1) failSsl("AEAD SET_TAG");
        if (EVP_CipherUpdate(ctx.get(), (unsigned char*)out.data(), &len,
                             (const unsigned char*)in.data(), (int)ctLen) != 1) failSsl("AEAD dec update");
        int ptLen = len;
        int fin = EVP_CipherFinal_ex(ctx.get(), (unsigned char*)out.data() + ptLen, &len);
        if (fin != 1) fail("OSError", "AEAD 认证失败：密钥/nonce/AAD/密文不匹配或数据被篡改");
        out.resize((size_t)(ptLen + len));
        return out;
    }
}

XW_FN(fn_aes_gcm_encrypt)
    need(argc, 3, "aes_gcm_encrypt");
    return retBytes(aeadCrypt("aes-256-gcm", toBytes(args[0]), toBytes(args[1]), toBytes(args[2]),
                              optStr(args, argc, 3, ""), true, 16));
XW_END
XW_FN(fn_aes_gcm_decrypt)
    need(argc, 3, "aes_gcm_decrypt");
    return retBytes(aeadCrypt("aes-256-gcm", toBytes(args[0]), toBytes(args[1]), toBytes(args[2]),
                              optStr(args, argc, 3, ""), false, 16));
XW_END
XW_FN(fn_aead_encrypt)
    need(argc, 4, "aead_encrypt");
    return retBytes(aeadCrypt(toStr(args[0]), toBytes(args[1]), toBytes(args[2]), toBytes(args[3]),
                              optStr(args, argc, 4, ""), true, 16));
XW_END
XW_FN(fn_aead_decrypt)
    need(argc, 4, "aead_decrypt");
    return retBytes(aeadCrypt(toStr(args[0]), toBytes(args[1]), toBytes(args[2]), toBytes(args[3]),
                              optStr(args, argc, 4, ""), false, 16));
XW_END

// ---------------- 密钥、签名、非对称加解密 ----------------
std::string writePkeyPem(EVP_PKEY* pkey, bool isPriv, const std::string& pass = "") {
    UniqueBio b(BIO_new(BIO_s_mem()));
    int rc;
    if (isPriv) {
        if (pass.empty())
            rc = PEM_write_bio_PrivateKey(b.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr);
        else
            rc = PEM_write_bio_PrivateKey(b.get(), pkey, EVP_aes_256_cbc(),
                                          (unsigned char*)pass.c_str(), (int)pass.size(), nullptr, nullptr);
    } else {
        rc = PEM_write_bio_PUBKEY(b.get(), pkey);
    }
    if (rc != 1) failSsl("PEM_write_PrivateKey/PUBKEY");
    return bioToString(b.get());
}

UniquePkey genKey(const std::string& type, int bits, const std::string& curve) {
    std::string t = type;
    for (auto& c : t) c = (char)tolower((unsigned char)c);
    UniquePkeyCtx ctx;
    EVP_PKEY* raw = nullptr;
    if (t == "ed25519") {
        ctx.reset(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) failSsl("ed25519 keygen init");
    } else if (t == "rsa") {
        ctx.reset(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 || bits < 1024)
            failSsl("RSA keygen init (bits 需 >=1024)");
        if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) != 1) failSsl("set_rsa_keygen_bits");
    } else {
        int nid = OBJ_txt2nid(curve.c_str());
        if (nid == NID_undef) nid = NID_X9_62_prime256v1;
        ctx.reset(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) failSsl("EC keygen init");
        if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), nid) != 1) failSsl("set_ec_curve");
    }
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1) failSsl("EVP_PKEY_keygen");
    return UniquePkey(raw);
}

XW_FN(fn_key_generate)
    std::string type = optStr(args, argc, 0, "rsa");
    int bits = (int)optInt(args, argc, 1, 2048);
    std::string curve = optStr(args, argc, 2, "prime256v1");
    std::string pass = optStr(args, argc, 3, "");
    auto pk = genKey(type, bits, curve);
    std::string pub = writePkeyPem(pk.get(), false);
    std::string priv = writePkeyPem(pk.get(), true, pass);
    DictB d;
    d.setS("private_pem", priv); d.setS("public_pem", pub);
    d.setS("type", type);
    return d.raw();
XW_END

XW_FN(fn_key_sign)
    need(argc, 2, "key_sign");
    std::string priv = toStr(args[0]);
    std::string data = toBytes(args[1]);
    std::string alg = optStr(args, argc, 2, "sha256");
    bool pss = optBool(args, argc, 3, false);
    auto pk = loadPkey(priv, true);
    UniqueMdCtx ctx(EVP_MD_CTX_new());
    const EVP_MD* md = alg.empty() ? nullptr : findMd(alg);
    if (EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, pk.get()) != 1) failSsl("EVP_DigestSignInit");
    if (pss) {
        EVP_PKEY_CTX* pkctx = EVP_MD_CTX_get_pkey_ctx(ctx.get());
        EVP_PKEY_CTX_set_rsa_padding(pkctx, RSA_PKCS1_PSS_PADDING);
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pkctx, -1); // digest length
    }
    size_t slen = 0;
    if (EVP_DigestSign(ctx.get(), nullptr, &slen, (const unsigned char*)data.data(), data.size()) != 1)
        failSsl("EVP_DigestSign size");
    std::string sig(slen, '\0');
    if (EVP_DigestSign(ctx.get(), (unsigned char*)sig.data(), &slen,
                       (const unsigned char*)data.data(), data.size()) != 1)
        failSsl("EVP_DigestSign");
    sig.resize(slen);
    return retBytes(sig);
XW_END

XW_FN(fn_key_verify)
    need(argc, 3, "key_verify");
    std::string pub = toStr(args[0]);
    std::string data = toBytes(args[1]);
    std::string sig = toBytes(args[2]);
    std::string alg = optStr(args, argc, 3, "sha256");
    bool pss = optBool(args, argc, 4, false);
    auto pk = loadPkey(pub, false);
    UniqueMdCtx ctx(EVP_MD_CTX_new());
    const EVP_MD* md = alg.empty() ? nullptr : findMd(alg);
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, md, nullptr, pk.get()) != 1) failSsl("EVP_DigestVerifyInit");
    if (pss) {
        EVP_PKEY_CTX* pkctx = EVP_MD_CTX_get_pkey_ctx(ctx.get());
        EVP_PKEY_CTX_set_rsa_padding(pkctx, RSA_PKCS1_PSS_PADDING);
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pkctx, -1);
    }
    int rc = EVP_DigestVerify(ctx.get(), (const unsigned char*)sig.data(), sig.size(),
                              (const unsigned char*)data.data(), data.size());
    ERR_clear_error();
    return retBool(rc == 1);
XW_END

XW_FN(fn_rsa_crypt_pub)
    need(argc, 2, "rsa_encrypt");
    auto pk = loadPkey(toStr(args[0]), false);
    std::string in = toBytes(args[1]);
    std::string pad = optStr(args, argc, 2, "pkcs1");
    UniquePkeyCtx ctx(EVP_PKEY_CTX_new(pk.get(), nullptr));
    if (EVP_PKEY_encrypt_init(ctx.get()) != 1) failSsl("EVP_PKEY_encrypt_init");
    int pmode = (pad == "oaep") ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING;
    EVP_PKEY_CTX_set_rsa_padding(ctx.get(), pmode);
    size_t olen = 0;
    if (EVP_PKEY_encrypt(ctx.get(), nullptr, &olen, (const unsigned char*)in.data(), in.size()) != 1)
        failSsl("EVP_PKEY_encrypt size");
    std::string out(olen, '\0');
    if (EVP_PKEY_encrypt(ctx.get(), (unsigned char*)out.data(), &olen,
                         (const unsigned char*)in.data(), in.size()) != 1) failSsl("EVP_PKEY_encrypt");
    out.resize(olen);
    return retBytes(out);
XW_END

XW_FN(fn_rsa_crypt_priv)
    need(argc, 2, "rsa_decrypt");
    auto pk = loadPkey(toStr(args[0]), true);
    std::string in = toBytes(args[1]);
    std::string pad = optStr(args, argc, 2, "pkcs1");
    UniquePkeyCtx ctx(EVP_PKEY_CTX_new(pk.get(), nullptr));
    if (EVP_PKEY_decrypt_init(ctx.get()) != 1) failSsl("EVP_PKEY_decrypt_init");
    int pmode = (pad == "oaep") ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING;
    EVP_PKEY_CTX_set_rsa_padding(ctx.get(), pmode);
    size_t olen = 0;
    if (EVP_PKEY_decrypt(ctx.get(), nullptr, &olen, (const unsigned char*)in.data(), in.size()) != 1)
        failSsl("EVP_PKEY_decrypt size");
    std::string out(olen, '\0');
    if (EVP_PKEY_decrypt(ctx.get(), (unsigned char*)out.data(), &olen,
                         (const unsigned char*)in.data(), in.size()) != 1) failSsl("EVP_PKEY_decrypt");
    out.resize(olen);
    return retBytes(out);
XW_END

XW_FN(fn_ecdh_derive)
    need(argc, 2, "ecdh_derive");
    auto priv = loadPkey(toStr(args[0]), true);
    auto pub = loadPkey(toStr(args[1]), false);
    UniquePkeyCtx ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
    if (EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), pub.get()) != 1)
        failSsl("ECDH derive init/set_peer");
    size_t olen = 0;
    if (EVP_PKEY_derive(ctx.get(), nullptr, &olen) != 1) failSsl("ECDH size");
    std::string out(olen, '\0');
    if (EVP_PKEY_derive(ctx.get(), (unsigned char*)out.data(), &olen) != 1) failSsl("ECDH derive");
    out.resize(olen);
    return retBytes(out);
XW_END

// ---------------- X509 证书工具 ----------------
std::string xnameStr(X509_NAME* nm) {
    UniqueBio b(BIO_new(BIO_s_mem()));
    X509_NAME_print_ex(b.get(), nm, 0, XN_FLAG_ONELINE);
    return bioToString(b.get());
}

std::string asn1TimeStr(const ASN1_TIME* t) {
    UniqueBio b(BIO_new(BIO_s_mem()));
    ASN1_TIME_print(b.get(), t);
    return bioToString(b.get());
}

std::string pemOfX509(X509* x) {
    UniqueBio b(BIO_new(BIO_s_mem()));
    PEM_write_bio_X509(b.get(), x);
    return bioToString(b.get());
}

LaxValue* certToDict(X509* x) {
    DictB d;
    d.setS("subject", xnameStr(X509_get_subject_name(x)));
    d.setS("issuer", xnameStr(X509_get_issuer_name(x)));
    char cn[256] = {0};
    int cnl = X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, cn, sizeof(cn));
    d.setS("cn", cnl > 0 ? std::string(cn, (size_t)cnl) : "");
    d.setS("not_before", asn1TimeStr(X509_get0_notBefore(x)));
    d.setS("not_after", asn1TimeStr(X509_get0_notAfter(x)));
    d.setI("version", X509_get_version(x) + 1);
    ASN1_INTEGER* serial = X509_get_serialNumber(x);
    BIGNUM* sbn = ASN1_INTEGER_to_BN(serial, nullptr);
    if (sbn) {
        char* hx = BN_bn2hex(sbn);
        d.setS("serial", hx ? hx : "");
        if (hx) OPENSSL_free(hx);
        BN_free(sbn);
    } else d.setS("serial", "");
    int bsize = 0;
    unsigned char md256[EVP_MAX_MD_SIZE];
    unsigned int mlen = 0;
    if (X509_digest(x, EVP_sha256(), md256, &mlen) == 1) d.setS("sha256", hexOf(md256, mlen));
    unsigned char md1[EVP_MAX_MD_SIZE];
    if (X509_digest(x, EVP_sha1(), md1, &mlen) == 1) d.setS("sha1", hexOf(md1, mlen));
    EVP_PKEY* pk = X509_get_pubkey(x);
    if (pk) {
        int t = EVP_PKEY_base_id(pk);
        d.setS("pubkey_type", t == EVP_PKEY_RSA ? "RSA" : t == EVP_PKEY_EC ? "EC" :
                              t == EVP_PKEY_ED25519 ? "ED25519" : "OTHER");
        d.setI("pubkey_bits", EVP_PKEY_size(pk) * 8);
        d.setI("bits", EVP_PKEY_size(pk) * 8);
        EVP_PKEY_free(pk);
    } else { d.setS("pubkey_type", "NONE"); d.setI("pubkey_bits", 0); d.setI("bits", 0); }
    (void)bsize;
    d.setB("is_ca", X509_check_ca(x) == 1);
    // SAN
    ListB sans;
    int crit = 0;
    GENERAL_NAMES* gn = (GENERAL_NAMES*)X509_get_ext_d2i(x, NID_subject_alt_name, &crit, nullptr);
    if (gn) {
        int n = sk_GENERAL_NAME_num(gn);
        for (int i = 0; i < n; i++) {
            GENERAL_NAME* g = sk_GENERAL_NAME_value(gn, i);
            if (g->type == GEN_DNS || g->type == GEN_URI) {
                ASN1_IA5STRING* s = g->d.dNSName;
                sans.addS(std::string((const char*)ASN1_STRING_get0_data(s), (size_t)ASN1_STRING_length(s)));
            } else if (g->type == GEN_IPADD) {
                ASN1_OCTET_STRING* os = g->d.iPAddress;
                const unsigned char* p = ASN1_STRING_get0_data(os);
                int l = ASN1_STRING_length(os);
                char buf[INET6_ADDRSTRLEN] = {0};
                if ((l == 4 && inet_ntop(AF_INET, p, buf, sizeof buf)) ||
                    (l == 16 && inet_ntop(AF_INET6, p, buf, sizeof buf)))
                    sans.addS(buf);
            }
        }
        GENERAL_NAMES_free(gn);
    }
    d.set("sans", sans.raw());
    d.setS("pem", pemOfX509(x));
    return d.raw();
}

X509* loadX509Any(const std::string& src) {
    std::string text = readTextOrFile(src);
    UniqueBio b(BIO_new_mem_buf(text.data(), (int)text.size()));
    X509* x = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr);
    if (!x) {
        BIO_reset(b.get());
        x = d2i_X509_bio(b.get(), nullptr);
    }
    if (!x) failSsl("读取 X509 证书失败");
    return x;
}

std::vector<X509*> loadX509Chain(const std::string& src) {
    std::string text = readTextOrFile(src);
    UniqueBio b(BIO_new_mem_buf(text.data(), (int)text.size()));
    std::vector<X509*> out;
    for (;;) {
        X509* x = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr);
        if (!x) break;
        out.push_back(x);
    }
    ERR_clear_error();
    if (out.empty()) {
        BIO_reset(b.get());
        X509* x = d2i_X509_bio(b.get(), nullptr);
        if (x) out.push_back(x);
    }
    if (out.empty()) failSsl("PEM 中未找到证书");
    return out;
}

XW_FN(fn_x509_info)
    need(argc, 1, "x509_info");
    UniqueX509 x(loadX509Any(toStr(args[0])));
    return certToDict(x.get());
XW_END

UniquePkey buildCertCommon(X509** outX, const std::string& cn, const std::vector<std::string>& sans,
                           int days, const std::string& keyType, int bits, bool isCa,
                           const std::string& org, X509* issuerCert, EVP_PKEY* issuerKey) {
    auto key = genKey(keyType, bits, "prime256v1");
    X509* x = X509_new();
    if (!x) failSsl("X509_new");
    *outX = x;
    X509_set_version(x, 2);
    unsigned char sb[8];
    RAND_bytes(sb, 8);
    sb[0] &= 0x7f;
    BIGNUM* bn = BN_bin2bn(sb, 8, nullptr);
    ASN1_INTEGER* ai = BN_to_ASN1_INTEGER(bn, nullptr);
    X509_set_serialNumber(x, ai);
    ASN1_INTEGER_free(ai);
    BN_free(bn);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), (long)days * 86400L);
    X509_set_pubkey(x, key.get());

    X509_NAME* nm = X509_get_subject_name(x);
    if (!cn.empty()) X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
                                                (const unsigned char*)cn.c_str(), (int)cn.size(), -1, 0);
    if (!org.empty()) X509_NAME_add_entry_by_txt(nm, "O", MBSTRING_ASC,
                                                 (const unsigned char*)org.c_str(), (int)org.size(), -1, 0);
    X509_set_issuer_name(x, issuerCert ? X509_get_subject_name(issuerCert) : nm);

    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuerCert ? issuerCert : x, x, nullptr, nullptr, 0);
    auto addExt = [&](int nid, const std::string& val) {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, val.c_str());
        if (ext) { X509_add_ext(x, ext, -1); X509_EXTENSION_free(ext); }
    };
    addExt(NID_basic_constraints, isCa ? "critical,CA:TRUE" : "CA:FALSE");
    addExt(NID_key_usage, isCa ? "critical,keyCertSign,cRLSign,digitalSignature" : "digitalSignature,keyEncipherment");
    addExt(NID_subject_key_identifier, "hash");
    if (!sans.empty()) {
        std::string sanStr;
        for (size_t i = 0; i < sans.size(); i++) {
            if (i) sanStr += ",";
            const std::string& s = sans[i];
            unsigned char ipb[16];
            if (s.rfind("DNS:", 0) == 0 || s.rfind("IP:", 0) == 0 || s.rfind("URI:", 0) == 0) {
                sanStr += s;
            } else if (inet_pton(AF_INET, s.c_str(), ipb) == 1 || inet_pton(AF_INET6, s.c_str(), ipb) == 1) {
                sanStr += "IP:" + s;
            } else {
                sanStr += "DNS:" + s;
            }
        }
        addExt(NID_subject_alt_name, sanStr);
    }
    if (X509_sign(x, issuerKey ? issuerKey : key.get(), EVP_sha256()) <= 0) {
        X509_free(x); *outX = nullptr;
        failSsl("X509_sign");
    }
    return key;
}

XW_FN(fn_cert_self_signed)
    need(argc, 1, "cert_self_signed");
    std::string cn = toStr(args[0]);
    int days = (int)optInt(args, argc, 1, 365);
    std::vector<std::string> sans = argc >= 3 && !isNone(args[2]) ? toStrList(args[2]) : std::vector<std::string>{};
    std::string kt = optStr(args, argc, 3, "RSA");
    int bits = (int)optInt(args, argc, 4, 2048);
    bool isCa = optBool(args, argc, 5, false);
    std::string org = optStr(args, argc, 6, "");
    X509* rawX = nullptr;
    auto key = buildCertCommon(&rawX, cn, sans, days, kt, bits, isCa, org, nullptr, nullptr);
    UniqueX509 cert(rawX);
    DictB d;
    d.setS("cert_pem", pemOfX509(cert.get()));
    d.setS("key_pem", writePkeyPem(key.get(), true));
    return d.raw();
XW_END

XW_FN(fn_cert_sign_by_ca)
    // cert_sign_by_ca(cn, sans, ca_cert_pem, ca_key_pem, days=365, is_ca=false) -> {cert_pem,key_pem}
    need(argc, 4, "cert_sign_by_ca");
    std::string cn = toStr(args[0]);
    auto sans = toStrList(args[1]);
    UniqueX509 caCert(loadX509Any(toStr(args[2])));
    auto caKey = loadPkey(toStr(args[3]), true);
    int days = (int)optInt(args, argc, 4, 365);
    bool isCa = optBool(args, argc, 5, false);
    X509* rawX = nullptr;
    auto key = buildCertCommon(&rawX, cn, sans, days, "RSA", 2048, isCa, "", caCert.get(), caKey.get());
    UniqueX509 cert(rawX);
    DictB d;
    d.setS("cert_pem", pemOfX509(cert.get()));
    d.setS("key_pem", writePkeyPem(key.get(), true));
    return d.raw();
XW_END

XW_FN(fn_x509_verify)
    // x509_verify(cert_pem, ca_pem, hostname="") -> {ok, code, error}
    need(argc, 2, "x509_verify");
    UniqueX509 x(loadX509Any(toStr(args[0])));
    std::string caSrc = toStr(args[1]);
    std::vector<X509*> cas;
    // 支持多个根 CA 拼接 PEM（含单张自签 CA 作为信任锚）
    {
        UniqueBio b(BIO_new_mem_buf(caSrc.data(), (int)caSrc.size()));
        for (;;) {
            X509* c = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr);
            if (!c) break;
            cas.push_back(c);
        }
    }
    if (cas.empty()) {
        cas = loadX509Chain(caSrc);
    }
    std::string host = optStr(args, argc, 2, "");
    bool ok = false;
    int code = X509_V_OK;
    {
        X509_STORE_CTX* raw = X509_STORE_CTX_new();
        X509_STORE* store = X509_STORE_new();
        for (X509* c : cas) X509_STORE_add_cert(store, c);
        X509_STORE_set_default_paths(store);
        if (X509_STORE_CTX_init(raw, store, x.get(), nullptr) == 1) {
            if (!host.empty()) {
                X509_VERIFY_PARAM* p = X509_STORE_CTX_get0_param(raw);
                unsigned char ipb[16];
                if (inet_pton(AF_INET, host.c_str(), ipb) == 1 || inet_pton(AF_INET6, host.c_str(), ipb) == 1)
                    X509_VERIFY_PARAM_set1_ip_asc(p, host.c_str());
                else
                    X509_VERIFY_PARAM_set1_host(p, host.c_str(), host.size());
            }
            int vr = X509_verify_cert(raw);
            code = X509_STORE_CTX_get_error(raw);
            ok = (vr == 1);
        }
        X509_STORE_CTX_free(raw);
        X509_STORE_free(store);
    }
    for (X509* c : cas) X509_free(c);
    DictB d;
    d.setB("ok", ok);
    d.setI("code", code);
    d.setS("error", ok ? "" : X509_verify_cert_error_string(code));
    return d.raw();
XW_END

// ---------------- SSL_CTX / SSL 会话 ----------------
static int serverAlpnSelectCb(SSL*, const unsigned char** out, unsigned char* outlen,
                              const unsigned char* in, unsigned int inlen, void* arg) {
    // arg 指向 CtxHandle::alpnWire（持久生命周期），因为 OpenSSL 会在回调返回后才读取 *out 指向的数据
    auto* wire = static_cast<std::vector<unsigned char>*>(arg);
    if (!wire || wire->empty()) return SSL_TLSEXT_ERR_NOACK;
    int r = SSL_select_next_proto((unsigned char**)out, outlen, wire->data(), (unsigned int)wire->size(),
                                  in, inlen);
    return (r == OPENSSL_NPN_NEGOTIATED) ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}

struct CtxHandle : HandleBase {
    SSL_CTX* ctx = nullptr;
    std::vector<std::string> alpn;
    std::vector<unsigned char> alpnWire;
    std::mutex mu;
    CtxHandle() = default;
    ~CtxHandle() override { if (ctx) SSL_CTX_free(ctx); }
};

struct SslHandle : HandleBase {
    SSL* ssl = nullptr;
    int fd = -1;
    bool memBio = false;
    BIO* rbio = nullptr; // 非拥有（SSL 拥有所有权）
    BIO* wbio = nullptr;
    std::shared_ptr<CtxHandle> ctxKeep;
    std::mutex mu;
    ~SslHandle() override { if (ssl) SSL_free(ssl); }
};

HandleTable g_ctxTable, g_sslTable;

int protoVersionNum(const std::string& v) {
    if (v == "TLS1" || v == "TLS1.0") return TLS1_VERSION;
    if (v == "TLS1.1") return TLS1_1_VERSION;
    if (v == "TLS1.2") return TLS1_2_VERSION;
    if (v == "TLS1.3") return TLS1_3_VERSION;
    if (v.empty()) return 0;
    fail("ValueError", "未知 TLS 版本: " + v);
}

XW_FN(fn_ctx_new)
    SSL_CTX* c = SSL_CTX_new(TLS_method());
    if (!c) failSsl("SSL_CTX_new");
    auto h = std::make_shared<CtxHandle>();
    h->ctx = c;
    std::string minV = optStr(args, argc, 1, "TLS1.2");
    if (!minV.empty()) SSL_CTX_set_min_proto_version(c, protoVersionNum(minV));
    std::string maxV = optStr(args, argc, 2, "");
    if (!maxV.empty()) SSL_CTX_set_max_proto_version(c, protoVersionNum(maxV));
    SSL_CTX_set_options(c, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_mode(c, SSL_MODE_AUTO_RETRY);
    return retInt(g_ctxTable.add(h));
XW_END

XW_FN(fn_ctx_close)
    need(argc, 1, "ctx_close");
    return retBool(g_ctxTable.remove(toInt(args[0])));
XW_END

XW_FN(fn_ctx_load_cert)
    // ctx_load_cert(ctx, cert_or_file, key_or_file, password="")
    need(argc, 3, "ctx_load_cert");
    auto h = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    std::string certS = toStr(args[1]), keyS = toStr(args[2]);
    std::string pass = optStr(args, argc, 3, "");
    std::lock_guard<std::mutex> lk(h->mu);
    int ok1 = 0, ok2 = 0;
    if (looksPem(certS)) {
        std::string ct = certS;
        UniqueBio b(BIO_new_mem_buf(ct.data(), (int)ct.size()));
        X509* x = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr);
        if (!x) failSsl("加载 PEM 证书");
        ok1 = SSL_CTX_use_certificate(h->ctx, x);
        // 若 PEM 里附带了证书链则一并加载
        for (;;) {
            X509* cx = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr);
            if (!cx) break;
            SSL_CTX_add_extra_chain_cert(h->ctx, cx); // ctx 接管引用
        }
        ERR_clear_error();
        X509_free(x);
    } else {
        ok1 = SSL_CTX_use_certificate_chain_file(h->ctx, certS.c_str());
    }
    if (ok1 != 1) failSsl("SSL_CTX_use_certificate");

    if (looksPem(keyS) || pass.size() > 0) {
        auto pk = loadPkey(keyS, true, pass);
        ok2 = SSL_CTX_use_PrivateKey(h->ctx, pk.get());
    } else {
        // keyS 是文件路径
        ok2 = SSL_CTX_use_PrivateKey_file(h->ctx, keyS.c_str(), SSL_FILETYPE_PEM);
    }
    if (ok2 != 1) failSsl("SSL_CTX_use_PrivateKey");
    if (SSL_CTX_check_private_key(h->ctx) != 1) failSsl("SSL_CTX_check_private_key");
    return retBool(true);
XW_END

XW_FN(fn_ctx_load_ca)
    // ctx_load_ca(ctx, ca_pem_or_file, capath="")
    need(argc, 2, "ctx_load_ca");
    auto h = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    std::string caS = toStr(args[1]);
    std::string caPath = optStr(args, argc, 2, "");
    std::lock_guard<std::mutex> lk(h->mu);
    if (caS.find("-----BEGIN") != std::string::npos) {
        X509_STORE* store = SSL_CTX_get_cert_store(h->ctx);
        UniqueBio b(BIO_new_mem_buf(caS.data(), (int)caS.size()));
        int added = 0;
        for (;;) {
            X509* c = PEM_read_bio_X509(b.get(), nullptr, nullptr, nullptr);
            if (!c) break;
            if (X509_STORE_add_cert(store, c) == 1) added++;
            X509_free(c);
        }
        ERR_clear_error();
        if (added == 0) fail("OSError", "CA PEM 中没有可用证书");
    } else {
        if (SSL_CTX_load_verify_locations(h->ctx, caS.c_str(), caPath.empty() ? nullptr : caPath.c_str()) != 1)
            failSsl("SSL_CTX_load_verify_locations");
    }
    return retBool(true);
XW_END

XW_FN(fn_ctx_set_verify)
    need(argc, 2, "ctx_set_verify");
    auto h = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    int mode = 0;
    if (lax_is_string(args[1])) {
        std::string m = toStr(args[1]);
        if (m == "peer" || m == "required") mode = SSL_VERIFY_PEER;
        else if (m == "fail_if_no_peer_cert") mode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        else mode = SSL_VERIFY_NONE;
    } else mode = (int)toInt(args[1]);
    SSL_CTX_set_verify(h->ctx, mode, nullptr);
    return retBool(true);
XW_END

XW_FN(fn_ctx_set_cipher_list)
    need(argc, 2, "ctx_set_cipher_list");
    auto h = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    std::string s = toStr(args[1]);
    return retBool(SSL_CTX_set_cipher_list(h->ctx, s.c_str()) == 1);
XW_END

XW_FN(fn_ctx_set_ciphersuites)
    need(argc, 2, "ctx_set_ciphersuites");
    auto h = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    std::string s = toStr(args[1]);
    return retBool(SSL_CTX_set_ciphersuites(h->ctx, s.c_str()) == 1);
XW_END

XW_FN(fn_ctx_set_alpn)
    // ctx_set_alpn(ctx, ["h2", "http/1.1"])：同时设置客户端默认协议与服务端选择回调
    need(argc, 2, "ctx_set_alpn");
    auto h = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    std::vector<std::string> list;
    if (isList(args[1])) list = toStrList(args[1]);
    else {
        std::string s = toStr(args[1]);
        size_t pos = 0;
        while (pos <= s.size()) {
            size_t comma = s.find(',', pos);
            std::string item = s.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
            if (!item.empty()) list.push_back(item);
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
    }
    std::lock_guard<std::mutex> lk(h->mu);
    h->alpn = list;
    h->alpnWire.clear();
    for (const auto& p : list) {
        if (p.empty() || p.size() > 255) continue;
        h->alpnWire.push_back((unsigned char)p.size());
        h->alpnWire.insert(h->alpnWire.end(), p.begin(), p.end());
    }
    SSL_CTX_set_alpn_select_cb(h->ctx, serverAlpnSelectCb, &h->alpnWire);
    if (!h->alpnWire.empty()) {
        int rc = SSL_CTX_set_alpn_protos(h->ctx, h->alpnWire.data(), (unsigned int)h->alpnWire.size());
        if (rc != 0) failSsl("SSL_CTX_set_alpn_protos");
    }
    return retBool(true);
XW_END

std::shared_ptr<SslHandle> newSslSession(LaxVM* /*unused*/, std::shared_ptr<CtxHandle> ch, bool server,
                                         int fd, const std::string& sni, bool useMemBio) {
    SSL* ssl = SSL_new(ch->ctx);
    if (!ssl) failSsl("SSL_new");
    auto s = std::make_shared<SslHandle>();
    s->ssl = ssl; s->ctxKeep = ch; s->fd = fd;
    if (server) SSL_set_accept_state(ssl);
    else SSL_set_connect_state(ssl);
    if (useMemBio) {
        BIO* r = BIO_new(BIO_s_mem());
        BIO* w = BIO_new(BIO_s_mem());
        if (!r || !w) { if (r) BIO_free(r); if (w) BIO_free(w); failSsl("BIO_s_mem"); }
        BIO_set_mem_eof_return(r, -1); // 内存空时返回 WANT_READ 而非 EOF
        s->rbio = r; s->wbio = w; s->memBio = true;
        SSL_set_bio(ssl, r, w); // SSL 接管 rbio 和 wbio
    } else if (fd >= 0) {
        if (SSL_set_fd(ssl, fd) != 1) failSsl("SSL_set_fd");
    }
    if (!sni.empty()) {
        if (!server) SSL_set_tlsext_host_name(ssl, sni.c_str());
        setVerifyHost(ssl, sni);
    }
    return s;
}

XW_FN(fn_ssl_new)
    // ssl_new(ctx, fd, server=false, servername="", alpn="")
    need(argc, 2, "ssl_new");
    auto ch = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    int fd = (int)toInt(args[1]);
    bool server = optBool(args, argc, 2, false);
    std::string sni = optStr(args, argc, 3, "");
    std::string alpn = optStr(args, argc, 4, "");
    if (fd < 0) fail("ValueError", "ssl_new 需要有效的 socket fd（内存 BIO 请用 ssl_mem_new）");
    if (fcntl(fd, F_GETFD) < 0) failOSError("ssl_new socket fd 无效", errno);
    auto s = newSslSession(vm, ch, server, fd, sni, false);
    if (!alpn.empty() && !server) {
        std::vector<unsigned char> wire;
        if (alpn.find(',') != std::string::npos || isList(argc >= 5 ? args[4] : nullptr)) {
            auto list = isList(args[4]) ? toStrList(args[4]) : std::vector<std::string>{};
            if (list.empty()) { size_t pos = 0; while (pos <= alpn.size()) { size_t c = alpn.find(',', pos); std::string it = alpn.substr(pos, c == std::string::npos ? std::string::npos : c - pos); if (!it.empty()) list.push_back(it); if (c == std::string::npos) break; pos = c + 1; } }
            for (auto& p : list) { wire.push_back((unsigned char)p.size()); wire.insert(wire.end(), p.begin(), p.end()); }
        } else {
            wire.push_back((unsigned char)alpn.size());
            wire.insert(wire.end(), alpn.begin(), alpn.end());
        }
        SSL_set_alpn_protos(s->ssl, wire.data(), (unsigned int)wire.size());
    }
    return retInt(g_sslTable.add(s));
XW_END

XW_FN(fn_ssl_mem_new)
    // ssl_mem_new(ctx, server=false, servername="") -> ssl handle（使用内存 BIO）
    need(argc, 1, "ssl_mem_new");
    auto ch = g_ctxTable.getAs<CtxHandle>(toInt(args[0]), "ctx");
    bool server = optBool(args, argc, 1, false);
    std::string sni = optStr(args, argc, 2, "");
    auto s = newSslSession(vm, ch, server, -1, sni, true);
    return retInt(g_sslTable.add(s));
XW_END

XW_FN(fn_ssl_bio_in)
    need(argc, 2, "ssl_bio_in");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    if (!s->memBio) fail("ValueError", "ssl_bio_in 仅用于 ssl_mem_new 创建的内存 TLS 会话");
    std::string d = toBytes(args[1]);
    std::lock_guard<std::mutex> lk(s->mu);
    int r = BIO_write(s->rbio, d.data(), (int)d.size());
    if (r < 0) failSsl("BIO_write rbio");
    return retInt(r);
XW_END

XW_FN(fn_ssl_bio_out)
    need(argc, 1, "ssl_bio_out");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    if (!s->memBio) fail("ValueError", "ssl_bio_out 仅用于 ssl_mem_new 创建的内存 TLS 会话");
    std::lock_guard<std::mutex> lk(s->mu);
    std::string out;
    char buf[16384];
    while (BIO_ctrl_pending(s->wbio) > 0) {
        int n = BIO_read(s->wbio, buf, sizeof buf);
        if (n <= 0) break;
        out.append(buf, (size_t)n);
    }
    return retBytes(out);
XW_END

XW_FN(fn_ssl_handshake)
    // ssl_handshake(ssl, timeout_ms=30000) -> bool（内存 BIO 模式 WANT_READ 时返回 false，喂数据后重调）
    need(argc, 1, "ssl_handshake");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    int timeoutMs = (int)optInt(args, argc, 1, 30000);
    std::lock_guard<std::mutex> lk(s->mu);
    auto t0 = std::chrono::steady_clock::now();
    for (;;) {
        int r = SSL_do_handshake(s->ssl);
        if (r == 1) return retBool(true);
        int err = SSL_get_error(s->ssl, r);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            if (s->memBio) return retBool(false);
            int rem = -1;
            if (timeoutMs >= 0) {
                int64_t el = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0).count();
                rem = (int)((int64_t)timeoutMs - el);
                if (rem <= 0) fail("OSError", "TLS handshake 超时");
            }
            short ev = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            int re = waitFdEvents(s->fd, ev, rem);
            if (re == 0) fail("OSError", "TLS handshake 超时");
            if (re & (POLLERR | POLLNVAL)) fail("OSError", "TLS handshake socket 错误");
            continue;
        }
        std::string detail = drainSslErrors("");
        long vrc = SSL_get_verify_result(s->ssl);
        std::string extra = " (ssl_err=" + std::to_string(err) + ", errno=" + std::to_string(errno) +
                            ", verify=" + std::to_string(vrc) + ":" +
                            X509_verify_cert_error_string(vrc) + ")";
        if (detail.empty() || detail.find("(openssl failed)") != std::string::npos)
            fail("OSError", std::string("TLS handshake failed") + extra);
        fail("OSError", "TLS handshake failed: " + detail + extra);
    }
XW_END

XW_FN(fn_ssl_read)
    // ssl_read(ssl, max_bytes[, timeout_ms]) -> bytes / None(超时或需更多数据)；b"" 表示对端 close_notify 或 EOF
    need(argc, 2, "ssl_read");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    int maxn = (int)toInt(args[1]);
    if (maxn <= 0) return retBytes(nullptr, 0);
    if (maxn > 64 * 1024 * 1024) maxn = 64 * 1024 * 1024;
    int timeoutMs = (int)optInt(args, argc, 2, -1);
    std::string buf((size_t)maxn, '\0');
    auto t0 = std::chrono::steady_clock::now();
    std::unique_lock<std::mutex> lk(s->mu);
    for (;;) {
        ERR_clear_error();
        int r = SSL_read(s->ssl, buf.data(), maxn);
        if (r > 0) return retBytes(buf.data(), (size_t)r);
        int err = SSL_get_error(s->ssl, r);
        if (err == SSL_ERROR_ZERO_RETURN) return retBytes(nullptr, 0);
        if (err == SSL_ERROR_SYSCALL && r == 0) return retBytes(nullptr, 0);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            if (s->memBio) return nullptr; // 需要 ssl_bio_in 更多密文
            int rem = -1;
            if (timeoutMs >= 0) {
                int64_t el = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0).count();
                rem = (int)((int64_t)timeoutMs - el);
                if (rem <= 0) return nullptr;
            }
            short ev = (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            lk.unlock();
            int re = waitFdEvents(s->fd, ev, rem);
            lk.lock();
            if (re == 0) return nullptr;
            continue;
        }
        failSsl("TLS read failed");
    }
XW_END

XW_FN(fn_ssl_write)
    need(argc, 2, "ssl_write");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    std::string data = toBytes(args[1]);
    int timeoutMs = (int)optInt(args, argc, 2, -1);
    size_t off = 0;
    auto t0 = std::chrono::steady_clock::now();
    std::unique_lock<std::mutex> lk(s->mu);
    while (off < data.size()) {
        ERR_clear_error();
        int chunk = (int)std::min<size_t>(data.size() - off, 16384);
        int r = SSL_write(s->ssl, data.data() + off, chunk);
        if (r > 0) { off += (size_t)r; continue; }
        int err = SSL_get_error(s->ssl, r);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            if (s->memBio) fail("OSError", "内存 BIO SSL_write 阻塞（wbio 应无阻塞，请检查状态）");
            int rem = -1;
            if (timeoutMs >= 0) {
                int64_t el = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0).count();
                rem = (int)((int64_t)timeoutMs - el);
                if (rem <= 0) fail("OSError", "TLS write 超时");
            }
            lk.unlock();
            int re = waitFdEvents(s->fd, (err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT, rem);
            lk.lock();
            if (re == 0) fail("OSError", "TLS write 超时");
            continue;
        }
        failSsl("TLS write failed");
    }
    return retInt((int64_t)off);
XW_END

XW_FN(fn_ssl_shutdown)
    need(argc, 1, "ssl_shutdown");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    std::lock_guard<std::mutex> lk(s->mu);
    ERR_clear_error();
    int r = SSL_shutdown(s->ssl);
    ERR_clear_error();
    return retBool(r >= 0);
XW_END

XW_FN(fn_ssl_close)
    need(argc, 1, "ssl_close");
    return retBool(g_sslTable.remove(toInt(args[0])));
XW_END

XW_FN(fn_ssl_pending)
    need(argc, 1, "ssl_pending");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    return retInt(SSL_pending(s->ssl));
XW_END

XW_FN(fn_ssl_is_init_finished)
    need(argc, 1, "ssl_is_init_finished");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    return retBool(SSL_is_init_finished(s->ssl) ? true : false);
XW_END

XW_FN(fn_ssl_version)
    need(argc, 1, "ssl_version");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    const char* v = SSL_get_version(s->ssl);
    return retStr(v ? v : "");
XW_END

XW_FN(fn_ssl_cipher)
    need(argc, 1, "ssl_cipher");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    const char* v = SSL_get_cipher_name(s->ssl);
    return retStr(v ? v : "");
XW_END

XW_FN(fn_ssl_cipher_bits)
    need(argc, 1, "ssl_cipher_bits");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    int b = SSL_get_cipher_bits(s->ssl, nullptr);
    return retInt(b);
XW_END

XW_FN(fn_ssl_alpn)
    need(argc, 1, "ssl_alpn");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    const unsigned char* p = nullptr; unsigned int n = 0;
    SSL_get0_alpn_selected(s->ssl, &p, &n);
    return retStr((p && n) ? std::string((const char*)p, n) : std::string());
XW_END

XW_FN(fn_ssl_verify_result)
    need(argc, 1, "ssl_verify_result");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    long v = SSL_get_verify_result(s->ssl);
    DictB d;
    d.setB("ok", v == X509_V_OK);
    d.setI("code", (int64_t)v);
    d.setS("error", X509_verify_cert_error_string(v));
    return d.raw();
XW_END

XW_FN(fn_ssl_peer_cert)
    need(argc, 1, "ssl_peer_cert");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    X509* x = SSL_get1_peer_certificate(s->ssl);
    if (!x) return nullptr;
    UniqueX509 ux(x);
    return certToDict(x);
XW_END

XW_FN(fn_ssl_peer_cert_chain)
    need(argc, 1, "ssl_peer_cert_chain");
    auto s = g_sslTable.getAs<SslHandle>(toInt(args[0]), "ssl");
    ListB out;
    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(s->ssl);
    if (chain) {
        int n = sk_X509_num(chain);
        for (int i = 0; i < n; i++) out.add(certToDict(sk_X509_value(chain, i)));
    }
    return out.raw();
XW_END

const std::vector<std::pair<const char*, LaxNativeFn>>& entries() {
    static const std::vector<std::pair<const char*, LaxNativeFn>> v = {
        {"get_const", fn_get_const}, {"version", fn_version},
        {"rand_bytes", fn_rand_bytes}, {"base64_encode", fn_base64_encode}, {"base64_decode", fn_base64_decode},
        {"hex_encode", fn_hex_encode}, {"hex_decode", fn_hex_decode},
        {"hash", fn_hash}, {"hash_bytes", fn_hash_bytes}, {"hash_new", fn_hash_new},
        {"hash_update", fn_hash_update}, {"hash_final", fn_hash_final}, {"hash_close", fn_hash_close},
        {"hmac", fn_hmac}, {"hmac_bytes", fn_hmac_bytes}, {"hkdf", fn_hkdf}, {"pbkdf2", fn_pbkdf2},
        {"cipher_encrypt", fn_cipher_encrypt}, {"cipher_decrypt", fn_cipher_decrypt},
        {"aes_gcm_encrypt", fn_aes_gcm_encrypt}, {"aes_gcm_decrypt", fn_aes_gcm_decrypt},
        {"aead_encrypt", fn_aead_encrypt}, {"aead_decrypt", fn_aead_decrypt},
        {"key_generate", fn_key_generate}, {"key_sign", fn_key_sign}, {"key_verify", fn_key_verify},
        {"rsa_encrypt", fn_rsa_crypt_pub}, {"rsa_decrypt", fn_rsa_crypt_priv}, {"ecdh_derive", fn_ecdh_derive},
        {"x509_info", fn_x509_info}, {"cert_self_signed", fn_cert_self_signed},
        {"cert_sign_by_ca", fn_cert_sign_by_ca}, {"x509_verify", fn_x509_verify},
        {"ctx_new", fn_ctx_new}, {"ctx_close", fn_ctx_close}, {"ctx_load_cert", fn_ctx_load_cert},
        {"ctx_load_ca", fn_ctx_load_ca}, {"ctx_set_verify", fn_ctx_set_verify},
        {"ctx_set_cipher_list", fn_ctx_set_cipher_list}, {"ctx_set_ciphersuites", fn_ctx_set_ciphersuites},
        {"ctx_set_alpn", fn_ctx_set_alpn},
        {"ssl_new", fn_ssl_new}, {"ssl_mem_new", fn_ssl_mem_new}, {"ssl_bio_in", fn_ssl_bio_in},
        {"ssl_bio_out", fn_ssl_bio_out}, {"ssl_handshake", fn_ssl_handshake},
        {"ssl_read", fn_ssl_read}, {"ssl_write", fn_ssl_write}, {"ssl_shutdown", fn_ssl_shutdown},
        {"ssl_close", fn_ssl_close}, {"ssl_pending", fn_ssl_pending},
        {"ssl_is_init_finished", fn_ssl_is_init_finished}, {"ssl_version", fn_ssl_version},
        {"ssl_cipher", fn_ssl_cipher}, {"ssl_cipher_bits", fn_ssl_cipher_bits}, {"ssl_alpn", fn_ssl_alpn},
        {"ssl_verify_result", fn_ssl_verify_result}, {"ssl_peer_cert", fn_ssl_peer_cert},
        {"ssl_peer_cert_chain", fn_ssl_peer_cert_chain},
    };
    return v;
}

} // namespace

extern "C" void lax_extension_register(LaxVM* vm) {
    // 与 CPython/Go/Node 一致：忽略 SIGPIPE，将对端断管转换为可捕获的 EPIPE/OSError
    signal(SIGPIPE, SIG_IGN);
    for (const auto& kv : entries())
        lax_register_function(vm, "openssl", kv.first, kv.second, nullptr);
}
