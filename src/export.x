# 本文件由 tools/gen_export.py 自动生成：导出面 = C++ 原生函数 + 架构相关常量
import os
import ffi

def _load_native_lib():
    bases = [os.getcwd() + '/.x/module/openssl/c++/', './.x/module/openssl/c++/']
    xh = os.getenv('X_HOME', '')
    if xh != '':
        bases.append(xh + '/module/openssl/c++/')
    h = os.getenv('HOME', '')
    if h != '':
        bases.append(h + '/.x/module/openssl/c++/')
    archs = ['x86_64', 'aarch64-bionic', 'armv7-bionic', 'aarch64', 'armv7', 'x86']
    for b in bases:
        for a in archs:
            p = b + a + '/openssl.so'
            if os.isfile(p):
                return ffi.load(p)
    return ffi.load('openssl.so')

_c = _load_native_lib()
VERSION = "0.1.0"
get_const = _c.get_const
version = _c.version
rand_bytes = _c.rand_bytes
base64_encode = _c.base64_encode
base64_decode = _c.base64_decode
hex_encode = _c.hex_encode
hex_decode = _c.hex_decode
hash = _c.hash
hash_bytes = _c.hash_bytes
hash_new = _c.hash_new
hash_update = _c.hash_update
hash_final = _c.hash_final
hash_close = _c.hash_close
hmac = _c.hmac
hmac_bytes = _c.hmac_bytes
hkdf = _c.hkdf
pbkdf2 = _c.pbkdf2
cipher_encrypt = _c.cipher_encrypt
cipher_decrypt = _c.cipher_decrypt
aes_gcm_encrypt = _c.aes_gcm_encrypt
aes_gcm_decrypt = _c.aes_gcm_decrypt
aead_encrypt = _c.aead_encrypt
aead_decrypt = _c.aead_decrypt
key_generate = _c.key_generate
key_sign = _c.key_sign
key_verify = _c.key_verify
rsa_encrypt = _c.rsa_encrypt
rsa_decrypt = _c.rsa_decrypt
ecdh_derive = _c.ecdh_derive
x509_info = _c.x509_info
cert_self_signed = _c.cert_self_signed
cert_sign_by_ca = _c.cert_sign_by_ca
x509_verify = _c.x509_verify
ctx_new = _c.ctx_new
ctx_close = _c.ctx_close
ctx_load_cert = _c.ctx_load_cert
ctx_load_ca = _c.ctx_load_ca
ctx_set_verify = _c.ctx_set_verify
ctx_set_cipher_list = _c.ctx_set_cipher_list
ctx_set_ciphersuites = _c.ctx_set_ciphersuites
ctx_set_alpn = _c.ctx_set_alpn
ssl_new = _c.ssl_new
ssl_mem_new = _c.ssl_mem_new
ssl_bio_in = _c.ssl_bio_in
ssl_bio_out = _c.ssl_bio_out
ssl_handshake = _c.ssl_handshake
ssl_read = _c.ssl_read
ssl_write = _c.ssl_write
ssl_shutdown = _c.ssl_shutdown
ssl_close = _c.ssl_close
ssl_pending = _c.ssl_pending
ssl_is_init_finished = _c.ssl_is_init_finished
ssl_version = _c.ssl_version
ssl_cipher = _c.ssl_cipher
ssl_cipher_bits = _c.ssl_cipher_bits
ssl_alpn = _c.ssl_alpn
ssl_verify_result = _c.ssl_verify_result
ssl_peer_cert = _c.ssl_peer_cert
ssl_peer_cert_chain = _c.ssl_peer_cert_chain
SSL_VERIFY_NONE = _c.get_const("SSL_VERIFY_NONE")
SSL_VERIFY_PEER = _c.get_const("SSL_VERIFY_PEER")
SSL_VERIFY_FAIL_IF_NO_PEER_CERT = _c.get_const("SSL_VERIFY_FAIL_IF_NO_PEER_CERT")
TLS1_2_VERSION = _c.get_const("TLS1_2_VERSION")
TLS1_3_VERSION = _c.get_const("TLS1_3_VERSION")
EVP_MAX_MD_SIZE = _c.get_const("EVP_MAX_MD_SIZE")
RSA_PKCS1_PADDING = _c.get_const("RSA_PKCS1_PADDING")
RSA_PKCS1_OAEP_PADDING = _c.get_const("RSA_PKCS1_OAEP_PADDING")
RSA_PKCS1_PSS_PADDING = _c.get_const("RSA_PKCS1_PSS_PADDING")
