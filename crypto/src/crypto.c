#include "crypto.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include "../pqc/mlkem1024/api.h"
#include "../pqc/mldsa65/api.h"

int crypto_random_bytes(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return 0;
    if (RAND_bytes(buf, (int)len) != 1) {
        return -1;
    }
    return 0;
}

void crypto_secure_wipe(void *v, size_t n) {
    if (v && n > 0) {
        OPENSSL_cleanse(v, n);
    }
}

int crypto_verify_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    if (!a || !b) return -1;
    return (CRYPTO_memcmp(a, b, len) == 0) ? 0 : -1;
}

int crypto_x25519_keypair(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!pctx) return -1;

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }

    size_t pk_len = X25519_KEY_LEN;
    size_t sk_len = X25519_KEY_LEN;
    if (EVP_PKEY_get_raw_public_key(pkey, pk, &pk_len) <= 0 ||
        EVP_PKEY_get_raw_private_key(pkey, sk, &sk_len) <= 0) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return 0;
}

int crypto_x25519_scalarmult(uint8_t *shared_secret, const uint8_t *sk, const uint8_t *pk) {
    if (!shared_secret || !sk || !pk) return -1;

    EVP_PKEY *priv_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sk, X25519_KEY_LEN);
    EVP_PKEY *peer_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pk, X25519_KEY_LEN);
    if (!priv_key || !peer_key) {
        if (priv_key) EVP_PKEY_free(priv_key);
        if (peer_key) EVP_PKEY_free(peer_key);
        return -1;
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv_key, NULL);
    if (!ctx) {
        EVP_PKEY_free(priv_key);
        EVP_PKEY_free(peer_key);
        return -1;
    }

    size_t secret_len = X25519_KEY_LEN;
    if (EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx, peer_key) <= 0 ||
        EVP_PKEY_derive(ctx, shared_secret, &secret_len) <= 0 ||
        secret_len != X25519_KEY_LEN) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(priv_key);
        EVP_PKEY_free(peer_key);
        return -1;
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(priv_key);
    EVP_PKEY_free(peer_key);
    return 0;
}

int crypto_hkdf_sha512(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len) {
    if (!ikm || !okm) return -1;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;

    char md[] = "SHA512";
    OSSL_PARAM params[5];
    int p = 0;
    params[p++] = OSSL_PARAM_construct_utf8_string("digest", md, 0);
    params[p++] = OSSL_PARAM_construct_octet_string("key", (void *)ikm, ikm_len);
    if (salt && salt_len > 0) {
        params[p++] = OSSL_PARAM_construct_octet_string("salt", (void *)salt, salt_len);
    }
    if (info && info_len > 0) {
        params[p++] = OSSL_PARAM_construct_octet_string("info", (void *)info, info_len);
    }
    params[p] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, okm, okm_len, params) <= 0) {
        EVP_KDF_CTX_free(kctx);
        return -1;
    }

    EVP_KDF_CTX_free(kctx);
    return 0;
}

int crypto_hkdf_sha512_extract(const uint8_t *salt, size_t salt_len,
                               const uint8_t *ikm, size_t ikm_len,
                               uint8_t *prk) {
    if (!ikm || !prk) return -1;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;

    int mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    char md[] = "SHA512";
    OSSL_PARAM params[5];
    int p = 0;
    params[p++] = OSSL_PARAM_construct_int("mode", &mode);
    params[p++] = OSSL_PARAM_construct_utf8_string("digest", md, 0);
    params[p++] = OSSL_PARAM_construct_octet_string("key", (void *)ikm, ikm_len);
    if (salt && salt_len > 0) {
        params[p++] = OSSL_PARAM_construct_octet_string("salt", (void *)salt, salt_len);
    }
    params[p] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, prk, SHA512_DIGEST_LEN, params) <= 0) {
        EVP_KDF_CTX_free(kctx);
        return -1;
    }

    EVP_KDF_CTX_free(kctx);
    return 0;
}

int crypto_hkdf_sha512_expand(const uint8_t *prk, size_t prk_len,
                              const uint8_t *info, size_t info_len,
                              uint8_t *okm, size_t okm_len) {
    if (!prk || !okm) return -1;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return -1;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;

    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    char md[] = "SHA512";
    OSSL_PARAM params[5];
    int p = 0;
    params[p++] = OSSL_PARAM_construct_int("mode", &mode);
    params[p++] = OSSL_PARAM_construct_utf8_string("digest", md, 0);
    params[p++] = OSSL_PARAM_construct_octet_string("key", (void *)prk, prk_len);
    if (info && info_len > 0) {
        params[p++] = OSSL_PARAM_construct_octet_string("info", (void *)info, info_len);
    }
    params[p] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, okm, okm_len, params) <= 0) {
        EVP_KDF_CTX_free(kctx);
        return -1;
    }

    EVP_KDF_CTX_free(kctx);
    return 0;
}

int crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t *out_mac) {
    if (!key || !data || !out_mac) return -1;
    unsigned int len = SHA256_DIGEST_LEN;
    if (!HMAC(EVP_sha256(), key, (int)key_len, data, data_len, out_mac, &len) || len != SHA256_DIGEST_LEN) {
        return -1;
    }
    return 0;
}

int crypto_sha256(const uint8_t *data, size_t len, uint8_t *out_hash) {
    if (!data || !out_hash) return -1;
    unsigned int out_len = SHA256_DIGEST_LEN;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) <= 0 ||
        EVP_DigestUpdate(ctx, data, len) <= 0 ||
        EVP_DigestFinal_ex(ctx, out_hash, &out_len) <= 0) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);
    return 0;
}

int crypto_sha512(const uint8_t *data, size_t len, uint8_t *out_hash) {
    if (!data || !out_hash) return -1;
    unsigned int out_len = SHA512_DIGEST_LEN;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    if (EVP_DigestInit_ex(ctx, EVP_sha512(), NULL) <= 0 ||
        EVP_DigestUpdate(ctx, data, len) <= 0 ||
        EVP_DigestFinal_ex(ctx, out_hash, &out_len) <= 0) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);
    return 0;
}

int crypto_aes_256_gcm_encrypt(const uint8_t *key,
                               const uint8_t *iv, size_t iv_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *plaintext, size_t plaintext_len,
                               uint8_t *ciphertext,
                               uint8_t *tag, size_t tag_len) {
    if (!key || !iv || !tag || (plaintext_len > 0 && (!plaintext || !ciphertext))) return -1;
    if (tag_len != AES_GCM_TAG_LEN) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) <= 0 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) <= 0 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    int len = 0;
    if (aad && aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
    }

    if (plaintext_len > 0) {
        if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)plaintext_len) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
    }

    uint8_t final_buf[32];
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, final_buf, &final_len) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)tag_len, tag) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

int crypto_aes_256_gcm_decrypt(const uint8_t *key,
                               const uint8_t *iv, size_t iv_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ciphertext, size_t ciphertext_len,
                               const uint8_t *tag, size_t tag_len,
                               uint8_t *plaintext) {
    if (!key || !iv || !tag || (ciphertext_len > 0 && (!ciphertext || !plaintext))) return -1;
    if (tag_len != AES_GCM_TAG_LEN) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) <= 0 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) <= 0 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    int len = 0;
    if (aad && aad_len > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
    }

    if (ciphertext_len > 0) {
        if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, (int)ciphertext_len) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tag_len, (void *)tag) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    uint8_t final_buf[32];
    int final_len = 0;
    int ret = EVP_DecryptFinal_ex(ctx, final_buf, &final_len);
    EVP_CIPHER_CTX_free(ctx);
    return (ret > 0) ? 0 : -1;
}

int crypto_mlkem1024_keypair(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(pk, sk);
}

int crypto_mlkem1024_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    if (!ct || !ss || !pk) return -1;
    return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(ct, ss, pk);
}

int crypto_mlkem1024_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    if (!ss || !ct || !sk) return -1;
    return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(ss, ct, sk);
}

int crypto_mldsa65_keypair(uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return -1;
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk, sk);
}

int crypto_mldsa65_sign(uint8_t *sig, size_t *sig_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sk) {
    if (!sig || !sig_len || !msg || !sk) return -1;
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig, sig_len, msg, msg_len, sk);
}

int crypto_mldsa65_verify(const uint8_t *sig, size_t sig_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *pk) {
    if (!sig || !msg || !pk) return -1;
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig, sig_len, msg, msg_len, pk);
}

/* Base64 implementation */
static const char b64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *crypto_base64_encode(const uint8_t *src, size_t len) {
    if (!src) return NULL;
    size_t out_len = 4 * ((len + 2) / 3);
    char *out = (char *)malloc(out_len + 1);
    if (!out) return NULL;

    size_t i = 0, j = 0;
    while (i < len) {
        size_t rem = len - i;
        uint32_t a = src[i++];
        uint32_t b = (rem > 1) ? src[i++] : 0;
        uint32_t c = (rem > 2) ? src[i++] : 0;

        uint32_t triple = (a << 16) | (b << 8) | c;

        out[j++] = b64_table[(triple >> 18) & 0x3F];
        out[j++] = b64_table[(triple >> 12) & 0x3F];
        out[j++] = (rem > 1) ? b64_table[(triple >> 6) & 0x3F] : '=';
        out[j++] = (rem > 2) ? b64_table[triple & 0x3F] : '=';
    }
    out[j] = '\0';
    return out;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=') return 0;
    return -1;
}

int crypto_base64_decode(const char *src, uint8_t *dst, size_t *dst_len) {
    if (!src || !dst || !dst_len) return -1;

    size_t in_len = strlen(src);
    char *clean = (char *)malloc(in_len + 1);
    if (!clean) return -1;
    size_t clean_len = 0;
    for (size_t k = 0; k < in_len; k++) {
        char c = src[k];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            clean[clean_len++] = c;
        }
    }
    clean[clean_len] = '\0';

    if (clean_len % 4 != 0) {
        free(clean);
        return -1;
    }

    size_t out_max = (clean_len / 4) * 3;
    if (clean_len > 0 && clean[clean_len - 1] == '=') out_max--;
    if (clean_len > 1 && clean[clean_len - 2] == '=') out_max--;

    if (*dst_len < out_max) {
        *dst_len = out_max;
        free(clean);
        return -2; /* buffer too small */
    }

    size_t i = 0, j = 0;
    while (i < clean_len) {
        int b0 = b64_val(clean[i++]);
        int b1 = b64_val(clean[i++]);
        int b2 = b64_val(clean[i++]);
        int b3 = b64_val(clean[i++]);
        if (b0 < 0 || b1 < 0 || b2 < 0 || b3 < 0) {
            free(clean);
            return -1;
        }

        uint32_t triple = ((uint32_t)b0 << 18) | ((uint32_t)b1 << 12) | ((uint32_t)b2 << 6) | (uint32_t)b3;

        if (j < out_max) dst[j++] = (triple >> 16) & 0xFF;
        if (j < out_max) dst[j++] = (triple >> 8) & 0xFF;
        if (j < out_max) dst[j++] = triple & 0xFF;
    }

    *dst_len = j;
    free(clean);
    return 0;
}

char *crypto_hex_encode(const uint8_t *src, size_t len) {
    if (!src) return NULL;
    char *out = (char *)malloc(len * 2 + 1);
    if (!out) return NULL;
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[(src[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[src[i] & 0x0F];
    }
    out[len * 2] = '\0';
    return out;
}

static int hex_char_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int crypto_hex_decode(const char *src, uint8_t *dst, size_t dst_len) {
    if (!src || !dst) return -1;
    size_t in_len = strlen(src);
    if (in_len != dst_len * 2) return -1;
    for (size_t i = 0; i < dst_len; i++) {
        int h = hex_char_val(src[i * 2]);
        int l = hex_char_val(src[i * 2 + 1]);
        if (h < 0 || l < 0) return -1;
        dst[i] = (uint8_t)((h << 4) | l);
    }
    return 0;
}
