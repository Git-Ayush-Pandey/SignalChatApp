#include "pqxdh.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static const char PQXDH_INFO[] = "PQXDH-Signal-App-v1";
static const char INIT_SIGN_PREFIX[] = "PQXDH_INIT_AUTH_V1";

static int prepare_init_transcript(const identity_public_t *alice_identity,
                                   const uint8_t *ephemeral_pub,
                                   uint32_t spk_id,
                                   bool has_opk,
                                   uint32_t opk_id,
                                   const uint8_t *pq_ciphertext,
                                   uint8_t **out_buf,
                                   size_t *out_len) {
    size_t prefix_len = strlen(INIT_SIGN_PREFIX);
    size_t total = prefix_len + X25519_KEY_LEN + MLDSA65_PUBLICKEY_BYTES +
                   X25519_KEY_LEN + 4 + 1 + 4 + MLKEM1024_CIPHERTEXT_BYTES;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -1;

    size_t offset = 0;
    memcpy(buf + offset, INIT_SIGN_PREFIX, prefix_len);
    offset += prefix_len;

    memcpy(buf + offset, alice_identity->classical_pub, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    memcpy(buf + offset, alice_identity->pq_pub, MLDSA65_PUBLICKEY_BYTES);
    offset += MLDSA65_PUBLICKEY_BYTES;

    memcpy(buf + offset, ephemeral_pub, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    buf[offset++] = (uint8_t)((spk_id >> 24) & 0xFF);
    buf[offset++] = (uint8_t)((spk_id >> 16) & 0xFF);
    buf[offset++] = (uint8_t)((spk_id >> 8) & 0xFF);
    buf[offset++] = (uint8_t)(spk_id & 0xFF);

    buf[offset++] = has_opk ? 1 : 0;

    buf[offset++] = (uint8_t)((opk_id >> 24) & 0xFF);
    buf[offset++] = (uint8_t)((opk_id >> 16) & 0xFF);
    buf[offset++] = (uint8_t)((opk_id >> 8) & 0xFF);
    buf[offset++] = (uint8_t)(opk_id & 0xFF);

    memcpy(buf + offset, pq_ciphertext, MLKEM1024_CIPHERTEXT_BYTES);
    offset += MLKEM1024_CIPHERTEXT_BYTES;

    *out_buf = buf;
    *out_len = total;
    return 0;
}

int pqxdh_initiator_handshake(const identity_keypair_t *alice_identity,
                              const prekey_bundle_t *bob_bundle,
                              uint8_t *out_master_sk,
                              pqxdh_init_message_t *out_init_msg) {
    if (!alice_identity || !bob_bundle || !out_master_sk || !out_init_msg) return -1;

    /* 1. Verify Bob's prekey bundle signature using Bob's ML-DSA-65 identity key */
    if (prekey_bundle_verify(bob_bundle) != 0) {
        return -2; /* Invalid prekey signature */
    }

    /* 2. Generate Alice's ephemeral keypair EK_A */
    uint8_t ek_pub[X25519_KEY_LEN];
    uint8_t ek_priv[X25519_KEY_LEN];
    if (crypto_x25519_keypair(ek_pub, ek_priv) != 0) {
        return -1;
    }

    /* 3. Encapsulate post-quantum shared secret to Bob's ML-KEM-1024 SPK */
    uint8_t ss_pq[MLKEM1024_SS_BYTES];
    uint8_t ct_pq[MLKEM1024_CIPHERTEXT_BYTES];
    if (crypto_mlkem1024_encaps(ct_pq, ss_pq, bob_bundle->spk_pq_pub) != 0) {
        crypto_secure_wipe(ek_priv, sizeof(ek_priv));
        return -1;
    }

    /* 4. Perform classical DH operations:
          DH1 = X25519(IK_A, SPK_B)
          DH2 = X25519(EK_A, IK_B)
          DH3 = X25519(EK_A, SPK_B)
          DH4 = X25519(EK_A, OPK_B) [if OPK present]
    */
    uint8_t dh1[X25519_KEY_LEN];
    uint8_t dh2[X25519_KEY_LEN];
    uint8_t dh3[X25519_KEY_LEN];
    uint8_t dh4[X25519_KEY_LEN];

    if (crypto_x25519_scalarmult(dh1, alice_identity->classical_priv, bob_bundle->spk_classical_pub) != 0 ||
        crypto_x25519_scalarmult(dh2, ek_priv, bob_bundle->identity.classical_pub) != 0 ||
        crypto_x25519_scalarmult(dh3, ek_priv, bob_bundle->spk_classical_pub) != 0) {
        crypto_secure_wipe(ek_priv, sizeof(ek_priv));
        crypto_secure_wipe(ss_pq, sizeof(ss_pq));
        return -1;
    }

    bool has_opk = bob_bundle->has_opk;
    if (has_opk) {
        if (crypto_x25519_scalarmult(dh4, ek_priv, bob_bundle->opk_pub) != 0) {
            crypto_secure_wipe(ek_priv, sizeof(ek_priv));
            crypto_secure_wipe(ss_pq, sizeof(ss_pq));
            return -1;
        }
    }

    /* 5. Construct Key Material KM = 0xFF^32 || DH1 || DH2 || DH3 [|| DH4] || SS_PQ */
    size_t km_len = 32 + (has_opk ? 4 : 3) * X25519_KEY_LEN + MLKEM1024_SS_BYTES;
    uint8_t *km = (uint8_t *)malloc(km_len);
    if (!km) {
        crypto_secure_wipe(ek_priv, sizeof(ek_priv));
        crypto_secure_wipe(ss_pq, sizeof(ss_pq));
        return -1;
    }

    size_t offset = 0;
    memset(km + offset, 0xFF, 32); /* 32 bytes 0xFF per PQXDH spec */
    offset += 32;

    memcpy(km + offset, dh1, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    memcpy(km + offset, dh2, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    memcpy(km + offset, dh3, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    if (has_opk) {
        memcpy(km + offset, dh4, X25519_KEY_LEN);
        offset += X25519_KEY_LEN;
    }

    memcpy(km + offset, ss_pq, MLKEM1024_SS_BYTES);
    offset += MLKEM1024_SS_BYTES;

    /* HKDF-SHA-512 derive SK */
    uint8_t salt[32] = {0};
    int ret = crypto_hkdf_sha512(salt, sizeof(salt),
                                 km, km_len,
                                 (const uint8_t *)PQXDH_INFO, strlen(PQXDH_INFO),
                                 out_master_sk, PQXDH_SK_LEN);

    /* Wipe ephemeral secrets */
    crypto_secure_wipe(km, km_len);
    free(km);
    crypto_secure_wipe(dh1, sizeof(dh1));
    crypto_secure_wipe(dh2, sizeof(dh2));
    crypto_secure_wipe(dh3, sizeof(dh3));
    if (has_opk) crypto_secure_wipe(dh4, sizeof(dh4));
    crypto_secure_wipe(ss_pq, sizeof(ss_pq));
    crypto_secure_wipe(ek_priv, sizeof(ek_priv));

    if (ret != 0) return -1;

    /* 6. Populate Alice's initial handshake message and sign it with ML-DSA-65 */
    memset(out_init_msg, 0, sizeof(*out_init_msg));
    identity_get_public(alice_identity, &out_init_msg->initiator_identity);
    memcpy(out_init_msg->ephemeral_pub, ek_pub, X25519_KEY_LEN);
    out_init_msg->spk_id = bob_bundle->spk_id;
    out_init_msg->has_opk = has_opk;
    out_init_msg->opk_id = has_opk ? bob_bundle->opk_id : 0;
    memcpy(out_init_msg->pq_ciphertext, ct_pq, MLKEM1024_CIPHERTEXT_BYTES);

    uint8_t *transcript = NULL;
    size_t transcript_len = 0;
    if (prepare_init_transcript(&out_init_msg->initiator_identity,
                                out_init_msg->ephemeral_pub,
                                out_init_msg->spk_id,
                                out_init_msg->has_opk,
                                out_init_msg->opk_id,
                                out_init_msg->pq_ciphertext,
                                &transcript, &transcript_len) != 0) {
        return -1;
    }

    out_init_msg->signature_len = MLDSA65_SIG_BYTES;
    ret = crypto_mldsa65_sign(out_init_msg->signature, &out_init_msg->signature_len,
                              transcript, transcript_len,
                              alice_identity->pq_priv);
    free(transcript);
    return ret;
}

int pqxdh_receiver_handshake(const identity_keypair_t *bob_identity,
                             prekey_store_t *bob_store,
                             const pqxdh_init_message_t *init_msg,
                             uint8_t *out_master_sk) {
    if (!bob_identity || !bob_store || !init_msg || !out_master_sk) return -1;

    /* 1. Verify Alice's ML-DSA-65 post-quantum signature on init message */
    uint8_t *transcript = NULL;
    size_t transcript_len = 0;
    if (prepare_init_transcript(&init_msg->initiator_identity,
                                init_msg->ephemeral_pub,
                                init_msg->spk_id,
                                init_msg->has_opk,
                                init_msg->opk_id,
                                init_msg->pq_ciphertext,
                                &transcript, &transcript_len) != 0) {
        return -1;
    }

    if (crypto_mldsa65_verify(init_msg->signature, init_msg->signature_len,
                              transcript, transcript_len,
                              init_msg->initiator_identity.pq_pub) != 0) {
        free(transcript);
        return -2; /* Invalid initiator signature */
    }
    free(transcript);

    /* 2. Check SPK matches Bob's active signed prekey */
    if (bob_store->signed_prekey.spk_id != init_msg->spk_id) {
        return -3; /* Unknown SPK */
    }

    /* 3. Decapsulate post-quantum shared secret using Bob's ML-KEM-1024 SPK private key */
    uint8_t ss_pq[MLKEM1024_SS_BYTES];
    if (crypto_mlkem1024_decaps(ss_pq, init_msg->pq_ciphertext, bob_store->signed_prekey.pq_priv) != 0) {
        return -4;
    }

    /* 4. Perform classical DH operations:
          DH1 = X25519(SPK_B, IK_A)
          DH2 = X25519(IK_B, EK_A)
          DH3 = X25519(SPK_B, EK_A)
          DH4 = X25519(OPK_B, EK_A) [if OPK present]
    */
    uint8_t dh1[X25519_KEY_LEN];
    uint8_t dh2[X25519_KEY_LEN];
    uint8_t dh3[X25519_KEY_LEN];
    uint8_t dh4[X25519_KEY_LEN];

    if (crypto_x25519_scalarmult(dh1, bob_store->signed_prekey.classical_priv, init_msg->initiator_identity.classical_pub) != 0 ||
        crypto_x25519_scalarmult(dh2, bob_identity->classical_priv, init_msg->ephemeral_pub) != 0 ||
        crypto_x25519_scalarmult(dh3, bob_store->signed_prekey.classical_priv, init_msg->ephemeral_pub) != 0) {
        crypto_secure_wipe(ss_pq, sizeof(ss_pq));
        return -1;
    }

    bool has_opk = init_msg->has_opk;
    if (has_opk) {
        uint8_t opk_priv[X25519_KEY_LEN];
        if (prekey_store_consume_opk(bob_store, init_msg->opk_id, opk_priv) != 0) {
            crypto_secure_wipe(ss_pq, sizeof(ss_pq));
            return -5; /* OPK not found or already consumed */
        }
        int ret_dh4 = crypto_x25519_scalarmult(dh4, opk_priv, init_msg->ephemeral_pub);
        crypto_secure_wipe(opk_priv, sizeof(opk_priv));
        if (ret_dh4 != 0) {
            crypto_secure_wipe(ss_pq, sizeof(ss_pq));
            return -1;
        }
    }

    /* 5. Reconstruct KM and derive SK */
    size_t km_len = 32 + (has_opk ? 4 : 3) * X25519_KEY_LEN + MLKEM1024_SS_BYTES;
    uint8_t *km = (uint8_t *)malloc(km_len);
    if (!km) {
        crypto_secure_wipe(ss_pq, sizeof(ss_pq));
        return -1;
    }

    size_t offset = 0;
    memset(km + offset, 0xFF, 32);
    offset += 32;

    memcpy(km + offset, dh1, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    memcpy(km + offset, dh2, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    memcpy(km + offset, dh3, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    if (has_opk) {
        memcpy(km + offset, dh4, X25519_KEY_LEN);
        offset += X25519_KEY_LEN;
    }

    memcpy(km + offset, ss_pq, MLKEM1024_SS_BYTES);
    offset += MLKEM1024_SS_BYTES;

    uint8_t salt[32] = {0};
    int ret = crypto_hkdf_sha512(salt, sizeof(salt),
                                 km, km_len,
                                 (const uint8_t *)PQXDH_INFO, strlen(PQXDH_INFO),
                                 out_master_sk, PQXDH_SK_LEN);

    crypto_secure_wipe(km, km_len);
    free(km);
    crypto_secure_wipe(dh1, sizeof(dh1));
    crypto_secure_wipe(dh2, sizeof(dh2));
    crypto_secure_wipe(dh3, sizeof(dh3));
    if (has_opk) crypto_secure_wipe(dh4, sizeof(dh4));
    crypto_secure_wipe(ss_pq, sizeof(ss_pq));

    return (ret == 0) ? 0 : -1;
}

