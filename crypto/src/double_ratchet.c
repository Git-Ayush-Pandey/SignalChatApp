#include "double_ratchet.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static const char RATCHET_INFO[] = "WhisperRatchet";
static const uint8_t MK_CONSTANT = 0x01;
static const uint8_t CK_CONSTANT = 0x02;

static int kdf_rk(const uint8_t *rk, const uint8_t *dh_out, size_t dh_len, uint8_t *new_rk, uint8_t *new_ck) {
    uint8_t prk[SHA512_DIGEST_LEN];
    if (crypto_hkdf_sha512_extract(rk, 32, dh_out, dh_len, prk) != 0) {
        return -1;
    }
    uint8_t okm[64];
    if (crypto_hkdf_sha512_expand(prk, SHA512_DIGEST_LEN,
                                  (const uint8_t *)RATCHET_INFO, strlen(RATCHET_INFO),
                                  okm, 64) != 0) {
        crypto_secure_wipe(prk, sizeof(prk));
        return -1;
    }
    memcpy(new_rk, okm, 32);
    memcpy(new_ck, okm + 32, 32);
    crypto_secure_wipe(prk, sizeof(prk));
    crypto_secure_wipe(okm, sizeof(okm));
    return 0;
}

static int kdf_ck(const uint8_t *ck, uint8_t *new_ck, uint8_t *mk) {
    if (crypto_hmac_sha256(ck, 32, &MK_CONSTANT, 1, mk) != 0) {
        return -1;
    }
    if (crypto_hmac_sha256(ck, 32, &CK_CONSTANT, 1, new_ck) != 0) {
        return -1;
    }
    return 0;
}

int double_ratchet_init_sender(double_ratchet_state_t *state,
                               const uint8_t *shared_master_sk,
                               const uint8_t *bob_dh_pub) {
    if (!state || !shared_master_sk || !bob_dh_pub) return -1;
    memset(state, 0, sizeof(*state));

    /* Initialize Alice's DH ratchet keypair */
    if (crypto_x25519_keypair(state->dhs_pub, state->dhs_priv) != 0) {
        return -1;
    }
    memcpy(state->dhr_pub, bob_dh_pub, X25519_KEY_LEN);
    state->has_dhr = true;

    /* Perform initial DH step: DH(dhs_priv, dhr_pub) */
    uint8_t dh_out[X25519_KEY_LEN];
    if (crypto_x25519_scalarmult(dh_out, state->dhs_priv, state->dhr_pub) != 0) {
        double_ratchet_wipe(state);
        return -1;
    }

    if (kdf_rk(shared_master_sk, dh_out, X25519_KEY_LEN, state->rk, state->cks) != 0) {
        crypto_secure_wipe(dh_out, sizeof(dh_out));
        double_ratchet_wipe(state);
        return -1;
    }
    state->has_cks = true;
    state->has_ckr = false;
    state->ns = 0;
    state->nr = 0;
    state->pn = 0;

    crypto_secure_wipe(dh_out, sizeof(dh_out));
    return 0;
}

int double_ratchet_init_receiver(double_ratchet_state_t *state,
                                 const uint8_t *shared_master_sk,
                                 const uint8_t *bob_dh_priv,
                                 const uint8_t *bob_dh_pub) {
    if (!state || !shared_master_sk || !bob_dh_priv || !bob_dh_pub) return -1;
    memset(state, 0, sizeof(*state));

    memcpy(state->dhs_priv, bob_dh_priv, X25519_KEY_LEN);
    memcpy(state->dhs_pub, bob_dh_pub, X25519_KEY_LEN);
    memcpy(state->rk, shared_master_sk, 32);
    state->has_dhr = false;
    state->has_cks = false;
    state->has_ckr = false;
    state->ns = 0;
    state->nr = 0;
    state->pn = 0;

    return 0;
}

static int add_skipped_key(double_ratchet_state_t *state,
                           const uint8_t *dhr, uint32_t n,
                           const uint8_t *mk) {
    if (state->skipped_keys_count >= MAX_SKIPPED_KEYS) {
        /* Evict oldest */
        memmove(&state->skipped_keys[0], &state->skipped_keys[1],
                (MAX_SKIPPED_KEYS - 1) * sizeof(skipped_key_entry_t));
        state->skipped_keys_count--;
    }
    size_t idx = state->skipped_keys_count++;
    memcpy(state->skipped_keys[idx].dhr, dhr, X25519_KEY_LEN);
    state->skipped_keys[idx].n = n;
    memcpy(state->skipped_keys[idx].mk, mk, AES_GCM_KEY_LEN);
    state->skipped_keys[idx].valid = true;
    return 0;
}

static int find_and_remove_skipped_key(double_ratchet_state_t *state,
                                       const uint8_t *dhr, uint32_t n,
                                       uint8_t *out_mk) {
    for (size_t i = 0; i < state->skipped_keys_count; i++) {
        if (state->skipped_keys[i].valid &&
            state->skipped_keys[i].n == n &&
            memcmp(state->skipped_keys[i].dhr, dhr, X25519_KEY_LEN) == 0) {
            memcpy(out_mk, state->skipped_keys[i].mk, AES_GCM_KEY_LEN);
            crypto_secure_wipe(&state->skipped_keys[i], sizeof(skipped_key_entry_t));
            state->skipped_keys[i].valid = false;
            return 0;
        }
    }
    return -1;
}

static int skip_message_keys(double_ratchet_state_t *state, uint32_t until) {
    if (state->nr + MAX_SKIP_LIMIT < until) {
        return -1; /* DOS limit exceeded */
    }
    if (!state->has_ckr) return 0;

    while (state->nr < until) {
        uint8_t mk[32];
        uint8_t next_ck[32];
        if (kdf_ck(state->ckr, next_ck, mk) != 0) {
            return -1;
        }
        memcpy(state->ckr, next_ck, 32);
        add_skipped_key(state, state->dhr_pub, state->nr, mk);
        crypto_secure_wipe(mk, sizeof(mk));
        crypto_secure_wipe(next_ck, sizeof(next_ck));
        state->nr++;
    }
    return 0;
}

static int dh_ratchet_step(double_ratchet_state_t *state, const ratchet_header_t *header, const uint8_t *pq_secret) {
    state->pn = state->ns;
    state->ns = 0;
    state->nr = 0;

    memcpy(state->dhr_pub, header->dhr, X25519_KEY_LEN);
    state->has_dhr = true;

    /* 1. Receiving chain: DH(dhs_priv, dhr_remote) [|| pq_secret] */
    uint8_t dh1[64];
    if (crypto_x25519_scalarmult(dh1, state->dhs_priv, state->dhr_pub) != 0) {
        return -1;
    }
    size_t dh1_len = X25519_KEY_LEN;
    if (pq_secret) {
        memcpy(dh1 + X25519_KEY_LEN, pq_secret, 32);
        dh1_len += 32;
    }

    if (kdf_rk(state->rk, dh1, dh1_len, state->rk, state->ckr) != 0) {
        crypto_secure_wipe(dh1, sizeof(dh1));
        return -1;
    }
    state->has_ckr = true;
    crypto_secure_wipe(dh1, sizeof(dh1));

    /* 2. Generate new local dhs keypair */
    if (crypto_x25519_keypair(state->dhs_pub, state->dhs_priv) != 0) {
        return -1;
    }

    /* 3. Sending chain: DH(dhs_priv_new, dhr_remote) */
    uint8_t dh2[X25519_KEY_LEN];
    if (crypto_x25519_scalarmult(dh2, state->dhs_priv, state->dhr_pub) != 0) {
        return -1;
    }
    if (kdf_rk(state->rk, dh2, X25519_KEY_LEN, state->rk, state->cks) != 0) {
        crypto_secure_wipe(dh2, sizeof(dh2));
        return -1;
    }
    state->has_cks = true;
    crypto_secure_wipe(dh2, sizeof(dh2));

    return 0;
}

int double_ratchet_encrypt_ex(double_ratchet_state_t *state,
                              const uint8_t *plaintext, size_t plaintext_len,
                              const uint8_t *pq_secret,
                              bool force_dh_step,
                              ratchet_header_t *out_header,
                              uint8_t *out_iv,
                              uint8_t *out_ciphertext,
                              uint8_t *out_tag) {
    if (!state || !out_header || !out_iv || !out_tag) return -1;
    if (plaintext_len > 0 && (!plaintext || !out_ciphertext)) return -1;

    if (force_dh_step && state->has_dhr) {
        state->pn = state->ns;
        state->ns = 0;
        state->nr = 0;
        if (crypto_x25519_keypair(state->dhs_pub, state->dhs_priv) != 0) return -1;
        uint8_t dh[64];
        if (crypto_x25519_scalarmult(dh, state->dhs_priv, state->dhr_pub) != 0) return -1;
        size_t dh_len = X25519_KEY_LEN;
        if (pq_secret) {
            memcpy(dh + X25519_KEY_LEN, pq_secret, 32);
            dh_len += 32;
        }
        if (kdf_rk(state->rk, dh, dh_len, state->rk, state->cks) != 0) {
            crypto_secure_wipe(dh, sizeof(dh));
            return -1;
        }
        state->has_cks = true;
        crypto_secure_wipe(dh, sizeof(dh));
    }

    if (!state->has_cks) return -1;

    /* 1. Advance sending chain */
    uint8_t mk[32];
    uint8_t next_ck[32];
    if (kdf_ck(state->cks, next_ck, mk) != 0) {
        return -1;
    }
    memcpy(state->cks, next_ck, 32);
    crypto_secure_wipe(next_ck, sizeof(next_ck));

    /* 2. Populate header */
    memcpy(out_header->dhr, state->dhs_pub, X25519_KEY_LEN);
    out_header->pn = state->pn;
    out_header->n = state->ns;
    state->ns++;

    /* 3. Generate random 12-byte IV */
    if (crypto_random_bytes(out_iv, AES_GCM_IV_LEN) != 0) {
        crypto_secure_wipe(mk, sizeof(mk));
        return -1;
    }

    /* 4. Encrypt using AES-256-GCM with header in AAD */
    int ret = crypto_aes_256_gcm_encrypt(mk,
                                         out_iv, AES_GCM_IV_LEN,
                                         (const uint8_t *)out_header, sizeof(*out_header),
                                         plaintext, plaintext_len,
                                         out_ciphertext,
                                         out_tag, AES_GCM_TAG_LEN);
    crypto_secure_wipe(mk, sizeof(mk));
    return ret;
}

int double_ratchet_encrypt(double_ratchet_state_t *state,
                           const uint8_t *plaintext, size_t plaintext_len,
                           ratchet_header_t *out_header,
                           uint8_t *out_iv,
                           uint8_t *out_ciphertext,
                           uint8_t *out_tag) {
    return double_ratchet_encrypt_ex(state, plaintext, plaintext_len, NULL, false,
                                     out_header, out_iv, out_ciphertext, out_tag);
}

int double_ratchet_decrypt_ex(double_ratchet_state_t *state,
                              const ratchet_header_t *header,
                              const uint8_t *pq_secret,
                              const uint8_t *iv,
                              const uint8_t *ciphertext, size_t ciphertext_len,
                              const uint8_t *tag,
                              uint8_t *out_plaintext) {
    if (!state || !header || !iv || !tag) return -1;
    if (ciphertext_len > 0 && (!ciphertext || !out_plaintext)) return -1;

    /* Check if skipped key exists */
    uint8_t mk[32];
    if (find_and_remove_skipped_key(state, header->dhr, header->n, mk) == 0) {
        int ret = crypto_aes_256_gcm_decrypt(mk,
                                             iv, AES_GCM_IV_LEN,
                                             (const uint8_t *)header, sizeof(*header),
                                             ciphertext, ciphertext_len,
                                             tag, AES_GCM_TAG_LEN,
                                             out_plaintext);
        crypto_secure_wipe(mk, sizeof(mk));
        return ret;
    }

    /* If new remote DH ratchet key */
    if (!state->has_dhr || memcmp(header->dhr, state->dhr_pub, X25519_KEY_LEN) != 0) {
        if (skip_message_keys(state, header->pn) != 0) {
            return -2; /* Replay or DOS */
        }
        if (dh_ratchet_step(state, header, pq_secret) != 0) {
            return -3;
        }
    }

    /* Skip any earlier messages in this chain */
    if (skip_message_keys(state, header->n) != 0) {
        return -4;
    }

    /* Derive message key */
    uint8_t next_ck[32];
    if (kdf_ck(state->ckr, next_ck, mk) != 0) {
        return -5;
    }
    memcpy(state->ckr, next_ck, 32);
    crypto_secure_wipe(next_ck, sizeof(next_ck));
    state->nr++;

    /* Decrypt with AES-256-GCM and verify AAD */
    int ret = crypto_aes_256_gcm_decrypt(mk,
                                         iv, AES_GCM_IV_LEN,
                                         (const uint8_t *)header, sizeof(*header),
                                         ciphertext, ciphertext_len,
                                         tag, AES_GCM_TAG_LEN,
                                         out_plaintext);
    crypto_secure_wipe(mk, sizeof(mk));
    return ret;
}

int double_ratchet_decrypt(double_ratchet_state_t *state,
                           const ratchet_header_t *header,
                           const uint8_t *iv,
                           const uint8_t *ciphertext, size_t ciphertext_len,
                           const uint8_t *tag,
                           uint8_t *out_plaintext) {
    return double_ratchet_decrypt_ex(state, header, NULL, iv, ciphertext, ciphertext_len, tag, out_plaintext);
}

void double_ratchet_wipe(double_ratchet_state_t *state) {
    if (state) {
        crypto_secure_wipe(state, sizeof(*state));
    }
}
