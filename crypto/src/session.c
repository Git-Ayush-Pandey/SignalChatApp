#include "session.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

static uint64_t current_time_ms(void) {
    return (uint64_t)time(NULL) * 1000ULL;
}

int session_init_outbound(session_t *session,
                          const char *peer_id,
                          const identity_keypair_t *my_identity,
                          const prekey_bundle_t *peer_bundle,
                          pqxdh_init_message_t *out_init_msg) {
    if (!session || !peer_id || !my_identity || !peer_bundle || !out_init_msg) return -1;
    memset(session, 0, sizeof(*session));

    strncpy(session->peer_id, peer_id, sizeof(session->peer_id) - 1);
    memcpy(&session->peer_identity, &peer_bundle->identity, sizeof(identity_public_t));

    /* 1. Perform PQXDH initiator handshake */
    uint8_t master_sk[PQXDH_SK_LEN];
    if (pqxdh_initiator_handshake(my_identity, peer_bundle, master_sk, out_init_msg) != 0) {
        return -1;
    }

    /* 2. Initialize Triple Ratchet sender with Bob's SPK classical public key */
    if (triple_ratchet_init_sender(&session->tr_state, master_sk, peer_bundle->spk_classical_pub) != 0) {
        crypto_secure_wipe(master_sk, sizeof(master_sk));
        return -1;
    }
    crypto_secure_wipe(master_sk, sizeof(master_sk));

    /* 3. Compute Safety Number */
    identity_public_t my_pub;
    identity_get_public(my_identity, &my_pub);
    identity_compute_safety_number(&my_pub, &peer_bundle->identity, session->safety_number, sizeof(session->safety_number));

    session->established_at = current_time_ms();
    session->last_activity_at = session->established_at;
    session->is_active = true;
    return 0;
}

int session_init_inbound(session_t *session,
                         const char *peer_id,
                         const identity_keypair_t *my_identity,
                         prekey_store_t *my_prekey_store,
                         const pqxdh_init_message_t *in_init_msg) {
    if (!session || !peer_id || !my_identity || !my_prekey_store || !in_init_msg) return -1;
    memset(session, 0, sizeof(*session));

    strncpy(session->peer_id, peer_id, sizeof(session->peer_id) - 1);
    memcpy(&session->peer_identity, &in_init_msg->initiator_identity, sizeof(identity_public_t));

    /* 1. Perform PQXDH receiver handshake */
    uint8_t master_sk[PQXDH_SK_LEN];
    if (pqxdh_receiver_handshake(my_identity, my_prekey_store, in_init_msg, master_sk) != 0) {
        return -1;
    }

    /* 2. Initialize Triple Ratchet receiver with Bob's SPK keypair */
    if (triple_ratchet_init_receiver(&session->tr_state, master_sk,
                                     my_prekey_store->signed_prekey.classical_priv,
                                     my_prekey_store->signed_prekey.classical_pub) != 0) {
        crypto_secure_wipe(master_sk, sizeof(master_sk));
        return -1;
    }
    crypto_secure_wipe(master_sk, sizeof(master_sk));

    /* 3. Compute Safety Number */
    identity_public_t my_pub;
    identity_get_public(my_identity, &my_pub);
    identity_compute_safety_number(&my_pub, &in_init_msg->initiator_identity, session->safety_number, sizeof(session->safety_number));

    session->established_at = current_time_ms();
    session->last_activity_at = session->established_at;
    session->is_active = true;
    return 0;
}

int session_encrypt(session_t *session,
                    const uint8_t *plaintext, size_t plaintext_len,
                    triple_ratchet_message_t *out_msg) {
    if (!session || !session->is_active || !out_msg) return -1;
    session->last_activity_at = current_time_ms();
    return triple_ratchet_encrypt(&session->tr_state, plaintext, plaintext_len, out_msg);
}

int session_decrypt(session_t *session,
                    const triple_ratchet_message_t *in_msg,
                    uint8_t *out_plaintext,
                    size_t *out_plaintext_len) {
    if (!session || !session->is_active || !in_msg || !out_plaintext || !out_plaintext_len) return -1;
    session->last_activity_at = current_time_ms();
    return triple_ratchet_decrypt(&session->tr_state, in_msg, out_plaintext, out_plaintext_len);
}

void session_wipe(session_t *session) {
    if (session) {
        triple_ratchet_wipe(&session->tr_state);
        crypto_secure_wipe(session, sizeof(*session));
    }
}

int vault_init(client_vault_t *vault) {
    if (!vault) return -1;
    memset(vault, 0, sizeof(*vault));
    if (identity_generate(&vault->my_identity) != 0) {
        return -1;
    }
    if (prekey_store_init(&vault->prekey_store, &vault->my_identity, 1, 50) != 0) {
        identity_wipe(&vault->my_identity);
        return -1;
    }
    vault->session_count = 0;
    return 0;
}

session_t *vault_get_session(client_vault_t *vault, const char *peer_id) {
    if (!vault || !peer_id) return NULL;
    for (size_t i = 0; i < vault->session_count; i++) {
        if (strncmp(vault->sessions[i].peer_id, peer_id, sizeof(vault->sessions[i].peer_id)) == 0 &&
            vault->sessions[i].is_active) {
            return &vault->sessions[i];
        }
    }
    return NULL;
}

session_t *vault_create_session(client_vault_t *vault, const char *peer_id) {
    if (!vault || !peer_id) return NULL;
    session_t *existing = vault_get_session(vault, peer_id);
    if (existing) return existing;

    if (vault->session_count >= MAX_SESSIONS) return NULL;
    session_t *s = &vault->sessions[vault->session_count++];
    memset(s, 0, sizeof(*s));
    strncpy(s->peer_id, peer_id, sizeof(s->peer_id) - 1);
    return s;
}

static const char VAULT_KDF_INFO[] = "SignalVaultKeyDerivationV1";

int vault_save_to_file(const client_vault_t *vault, const char *filepath, const char *password) {
    if (!vault || !filepath || !password) return -1;

    uint8_t salt[32];
    if (crypto_random_bytes(salt, sizeof(salt)) != 0) return -1;

    uint8_t vault_key[32];
    if (crypto_hkdf_sha512(salt, sizeof(salt),
                           (const uint8_t *)password, strlen(password),
                           (const uint8_t *)VAULT_KDF_INFO, strlen(VAULT_KDF_INFO),
                           vault_key, sizeof(vault_key)) != 0) {
        return -1;
    }

    uint8_t iv[AES_GCM_IV_LEN];
    if (crypto_random_bytes(iv, sizeof(iv)) != 0) {
        crypto_secure_wipe(vault_key, sizeof(vault_key));
        return -1;
    }

    size_t vault_sz = sizeof(*vault);
    uint8_t *ciphertext = (uint8_t *)malloc(vault_sz);
    if (!ciphertext) {
        crypto_secure_wipe(vault_key, sizeof(vault_key));
        return -1;
    }

    uint8_t tag[AES_GCM_TAG_LEN];
    if (crypto_aes_256_gcm_encrypt(vault_key, iv, sizeof(iv),
                                   salt, sizeof(salt),
                                   (const uint8_t *)vault, vault_sz,
                                   ciphertext,
                                   tag, sizeof(tag)) != 0) {
        crypto_secure_wipe(vault_key, sizeof(vault_key));
        free(ciphertext);
        return -1;
    }
    crypto_secure_wipe(vault_key, sizeof(vault_key));

    FILE *f = fopen(filepath, "wb");
    if (!f) {
        free(ciphertext);
        return -1;
    }

    /* File structure: [Salt (32)] [IV (12)] [Tag (16)] [Ciphertext (vault_sz)] */
    fwrite(salt, 1, sizeof(salt), f);
    fwrite(iv, 1, sizeof(iv), f);
    fwrite(tag, 1, sizeof(tag), f);
    fwrite(ciphertext, 1, vault_sz, f);
    fclose(f);

    free(ciphertext);
    return 0;
}

int vault_load_from_file(client_vault_t *vault, const char *filepath, const char *password) {
    if (!vault || !filepath || !password) return -1;

    FILE *f = fopen(filepath, "rb");
    if (!f) return -1;

    uint8_t salt[32];
    uint8_t iv[AES_GCM_IV_LEN];
    uint8_t tag[AES_GCM_TAG_LEN];

    if (fread(salt, 1, sizeof(salt), f) != sizeof(salt) ||
        fread(iv, 1, sizeof(iv), f) != sizeof(iv) ||
        fread(tag, 1, sizeof(tag), f) != sizeof(tag)) {
        fclose(f);
        return -1;
    }

    size_t vault_sz = sizeof(*vault);
    uint8_t *ciphertext = (uint8_t *)malloc(vault_sz);
    if (!ciphertext) {
        fclose(f);
        return -1;
    }

    if (fread(ciphertext, 1, vault_sz, f) != vault_sz) {
        free(ciphertext);
        fclose(f);
        return -1;
    }
    fclose(f);

    uint8_t vault_key[32];
    if (crypto_hkdf_sha512(salt, sizeof(salt),
                           (const uint8_t *)password, strlen(password),
                           (const uint8_t *)VAULT_KDF_INFO, strlen(VAULT_KDF_INFO),
                           vault_key, sizeof(vault_key)) != 0) {
        free(ciphertext);
        return -1;
    }

    if (crypto_aes_256_gcm_decrypt(vault_key, iv, sizeof(iv),
                                   salt, sizeof(salt),
                                   ciphertext, vault_sz,
                                   tag, sizeof(tag),
                                   (uint8_t *)vault) != 0) {
        crypto_secure_wipe(vault_key, sizeof(vault_key));
        free(ciphertext);
        /* SAFETY: wipe vault so it cannot be in a partially-written state */
        memset(vault, 0, vault_sz);
        return -2; /* Decryption or authentication failed (wrong password or corrupted vault) */
    }

    crypto_secure_wipe(vault_key, sizeof(vault_key));
    free(ciphertext);
    return 0;
}

void vault_wipe(client_vault_t *vault) {
    if (vault) {
        identity_wipe(&vault->my_identity);
        prekey_store_wipe(&vault->prekey_store);
        for (size_t i = 0; i < vault->session_count; i++) {
            session_wipe(&vault->sessions[i]);
        }
        crypto_secure_wipe(vault, sizeof(*vault));
    }
}

