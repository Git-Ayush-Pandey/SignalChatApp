#ifndef SIGNAL_DOUBLE_RATCHET_H
#define SIGNAL_DOUBLE_RATCHET_H

#include "crypto.h"

#define MAX_SKIPPED_KEYS 256
#define MAX_SKIP_LIMIT 2000

typedef struct {
    uint8_t dhr[X25519_KEY_LEN];
    uint32_t n;
    uint8_t mk[AES_GCM_KEY_LEN];
    bool valid;
} skipped_key_entry_t;

typedef struct {
    uint8_t dhs_pub[X25519_KEY_LEN];
    uint8_t dhs_priv[X25519_KEY_LEN];
    uint8_t dhr_pub[X25519_KEY_LEN];
    bool has_dhr;

    uint8_t rk[32];
    uint8_t cks[32];
    uint8_t ckr[32];
    bool has_cks;
    bool has_ckr;

    uint32_t ns;
    uint32_t nr;
    uint32_t pn;

    skipped_key_entry_t skipped_keys[MAX_SKIPPED_KEYS];
    size_t skipped_keys_count;
} double_ratchet_state_t;

typedef struct {
    uint8_t dhr[X25519_KEY_LEN];
    uint32_t pn;
    uint32_t n;
} ratchet_header_t;

#ifdef __cplusplus
extern "C" {
#endif

int double_ratchet_init_sender(double_ratchet_state_t *state,
                               const uint8_t *shared_master_sk,
                               const uint8_t *bob_dh_pub);

int double_ratchet_init_receiver(double_ratchet_state_t *state,
                                 const uint8_t *shared_master_sk,
                                 const uint8_t *bob_dh_priv,
                                 const uint8_t *bob_dh_pub);

int double_ratchet_encrypt(double_ratchet_state_t *state,
                           const uint8_t *plaintext, size_t plaintext_len,
                           ratchet_header_t *out_header,
                           uint8_t *out_iv,
                           uint8_t *out_ciphertext,
                           uint8_t *out_tag);

int double_ratchet_decrypt(double_ratchet_state_t *state,
                           const ratchet_header_t *header,
                           const uint8_t *iv,
                           const uint8_t *ciphertext, size_t ciphertext_len,
                           const uint8_t *tag,
                           uint8_t *out_plaintext);

int double_ratchet_encrypt_ex(double_ratchet_state_t *state,
                              const uint8_t *plaintext, size_t plaintext_len,
                              const uint8_t *pq_secret, /* 32 bytes or NULL */
                              bool force_dh_step,
                              ratchet_header_t *out_header,
                              uint8_t *out_iv,
                              uint8_t *out_ciphertext,
                              uint8_t *out_tag);

int double_ratchet_decrypt_ex(double_ratchet_state_t *state,
                              const ratchet_header_t *header,
                              const uint8_t *pq_secret, /* 32 bytes or NULL */
                              const uint8_t *iv,
                              const uint8_t *ciphertext, size_t ciphertext_len,
                              const uint8_t *tag,
                              uint8_t *out_plaintext);

void double_ratchet_wipe(double_ratchet_state_t *state);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_DOUBLE_RATCHET_H */
