#ifndef SIGNAL_CRYPTO_H
#define SIGNAL_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define X25519_KEY_LEN 32
#define AES_GCM_KEY_LEN 32
#define AES_GCM_IV_LEN 12
#define AES_GCM_TAG_LEN 16
#define SHA256_DIGEST_LEN 32
#define SHA512_DIGEST_LEN 64
#define HKDF_SALT_LEN 32

/* ML-KEM-1024 constants */
#define MLKEM1024_PUBLICKEY_BYTES 1568
#define MLKEM1024_SECRETKEY_BYTES 3168
#define MLKEM1024_CIPHERTEXT_BYTES 1568
#define MLKEM1024_SS_BYTES 32

/* ML-DSA-65 constants */
#define MLDSA65_PUBLICKEY_BYTES 1952
#define MLDSA65_SECRETKEY_BYTES 4032
#define MLDSA65_SIG_BYTES 3309

#ifdef __cplusplus
extern "C" {
#endif

/* Random number generation */
int crypto_random_bytes(uint8_t *buf, size_t len);

/* Secure wipe */
void crypto_secure_wipe(void *v, size_t n);

/* Constant-time comparison */
int crypto_verify_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* X25519 Diffie-Hellman */
int crypto_x25519_keypair(uint8_t *pk, uint8_t *sk);
int crypto_x25519_scalarmult(uint8_t *shared_secret, const uint8_t *sk, const uint8_t *pk);

/* HKDF-SHA-512 */
int crypto_hkdf_sha512(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len);

int crypto_hkdf_sha512_extract(const uint8_t *salt, size_t salt_len,
                               const uint8_t *ikm, size_t ikm_len,
                               uint8_t *prk);

int crypto_hkdf_sha512_expand(const uint8_t *prk, size_t prk_len,
                              const uint8_t *info, size_t info_len,
                              uint8_t *okm, size_t okm_len);

/* HMAC-SHA-256 */
int crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *data, size_t data_len,
                       uint8_t *out_mac);

/* SHA-256 and SHA-512 */
int crypto_sha256(const uint8_t *data, size_t len, uint8_t *out_hash);
int crypto_sha512(const uint8_t *data, size_t len, uint8_t *out_hash);

/* AES-256-GCM Authenticated Encryption */
int crypto_aes_256_gcm_encrypt(const uint8_t *key,
                               const uint8_t *iv, size_t iv_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *plaintext, size_t plaintext_len,
                               uint8_t *ciphertext,
                               uint8_t *tag, size_t tag_len);

int crypto_aes_256_gcm_decrypt(const uint8_t *key,
                               const uint8_t *iv, size_t iv_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ciphertext, size_t ciphertext_len,
                               const uint8_t *tag, size_t tag_len,
                               uint8_t *plaintext);

/* ML-KEM-1024 Wrapper */
int crypto_mlkem1024_keypair(uint8_t *pk, uint8_t *sk);
int crypto_mlkem1024_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int crypto_mlkem1024_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* ML-DSA-65 Wrapper */
int crypto_mldsa65_keypair(uint8_t *pk, uint8_t *sk);
int crypto_mldsa65_sign(uint8_t *sig, size_t *sig_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sk);
int crypto_mldsa65_verify(const uint8_t *sig, size_t sig_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *pk);

/* Base64 & Hex helpers */
char *crypto_base64_encode(const uint8_t *src, size_t len);
int crypto_base64_decode(const char *src, uint8_t *dst, size_t *dst_len);
char *crypto_hex_encode(const uint8_t *src, size_t len);
int crypto_hex_decode(const char *src, uint8_t *dst, size_t dst_len);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_CRYPTO_H */

