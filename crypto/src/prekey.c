#include "prekey.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static const char SPK_SIGN_PREFIX[] = "SIGNAL_POSTQUANTUM_SPK_V1";

static int prepare_spk_transcript(uint32_t spk_id,
                                  const uint8_t *classical_pub,
                                  const uint8_t *pq_pub,
                                  uint8_t **out_buf,
                                  size_t *out_len) {
    size_t prefix_len = strlen(SPK_SIGN_PREFIX);
    size_t total = prefix_len + 4 + X25519_KEY_LEN + MLKEM1024_PUBLICKEY_BYTES;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -1;

    size_t offset = 0;
    memcpy(buf + offset, SPK_SIGN_PREFIX, prefix_len);
    offset += prefix_len;

    buf[offset++] = (uint8_t)((spk_id >> 24) & 0xFF);
    buf[offset++] = (uint8_t)((spk_id >> 16) & 0xFF);
    buf[offset++] = (uint8_t)((spk_id >> 8) & 0xFF);
    buf[offset++] = (uint8_t)(spk_id & 0xFF);

    memcpy(buf + offset, classical_pub, X25519_KEY_LEN);
    offset += X25519_KEY_LEN;

    memcpy(buf + offset, pq_pub, MLKEM1024_PUBLICKEY_BYTES);
    offset += MLKEM1024_PUBLICKEY_BYTES;

    *out_buf = buf;
    *out_len = total;
    return 0;
}

int prekey_generate_signed(uint32_t spk_id,
                           const identity_keypair_t *identity,
                           signed_prekey_t *out_spk) {
    if (!identity || !out_spk) return -1;
    out_spk->spk_id = spk_id;

    if (crypto_x25519_keypair(out_spk->classical_pub, out_spk->classical_priv) != 0) {
        return -1;
    }
    if (crypto_mlkem1024_keypair(out_spk->pq_pub, out_spk->pq_priv) != 0) {
        crypto_secure_wipe(out_spk, sizeof(*out_spk));
        return -1;
    }

    uint8_t *transcript = NULL;
    size_t transcript_len = 0;
    if (prepare_spk_transcript(spk_id, out_spk->classical_pub, out_spk->pq_pub, &transcript, &transcript_len) != 0) {
        crypto_secure_wipe(out_spk, sizeof(*out_spk));
        return -1;
    }

    out_spk->signature_len = MLDSA65_SIG_BYTES;
    int ret = crypto_mldsa65_sign(out_spk->signature, &out_spk->signature_len,
                                  transcript, transcript_len,
                                  identity->pq_priv);
    free(transcript);
    if (ret != 0) {
        crypto_secure_wipe(out_spk, sizeof(*out_spk));
        return -1;
    }

    return 0;
}

int prekey_verify_signed(const identity_public_t *identity,
                         uint32_t spk_id,
                         const uint8_t *classical_pub,
                         const uint8_t *pq_pub,
                         const uint8_t *signature,
                         size_t signature_len) {
    if (!identity || !classical_pub || !pq_pub || !signature) return -1;

    uint8_t *transcript = NULL;
    size_t transcript_len = 0;
    if (prepare_spk_transcript(spk_id, classical_pub, pq_pub, &transcript, &transcript_len) != 0) {
        return -1;
    }

    int ret = crypto_mldsa65_verify(signature, signature_len, transcript, transcript_len, identity->pq_pub);
    free(transcript);
    return ret;
}

int prekey_store_init(prekey_store_t *store,
                      const identity_keypair_t *identity,
                      uint32_t initial_spk_id,
                      size_t num_opks) {
    if (!store || !identity) return -1;
    memset(store, 0, sizeof(*store));

    if (prekey_generate_signed(initial_spk_id, identity, &store->signed_prekey) != 0) {
        return -1;
    }

    if (num_opks > MAX_OPKS) num_opks = MAX_OPKS;
    store->opk_count = num_opks;

    for (size_t i = 0; i < num_opks; i++) {
        store->opks[i].opk_id = (uint32_t)(i + 1);
        store->opks[i].consumed = false;
        if (crypto_x25519_keypair(store->opks[i].pub, store->opks[i].priv) != 0) {
            prekey_store_wipe(store);
            return -1;
        }
    }

    return 0;
}

int prekey_store_get_bundle(const prekey_store_t *store,
                            const identity_keypair_t *identity,
                            prekey_bundle_t *bundle) {
    if (!store || !identity || !bundle) return -1;
    memset(bundle, 0, sizeof(*bundle));

    identity_get_public(identity, &bundle->identity);

    bundle->spk_id = store->signed_prekey.spk_id;
    memcpy(bundle->spk_classical_pub, store->signed_prekey.classical_pub, X25519_KEY_LEN);
    memcpy(bundle->spk_pq_pub, store->signed_prekey.pq_pub, MLKEM1024_PUBLICKEY_BYTES);
    memcpy(bundle->spk_signature, store->signed_prekey.signature, store->signed_prekey.signature_len);
    bundle->spk_signature_len = store->signed_prekey.signature_len;

    /* Find first unconsumed OPK */
    bundle->has_opk = false;
    for (size_t i = 0; i < store->opk_count; i++) {
        if (!store->opks[i].consumed) {
            bundle->has_opk = true;
            bundle->opk_id = store->opks[i].opk_id;
            memcpy(bundle->opk_pub, store->opks[i].pub, X25519_KEY_LEN);
            break;
        }
    }

    return 0;
}

int prekey_store_consume_opk(prekey_store_t *store,
                             uint32_t opk_id,
                             uint8_t *out_priv) {
    if (!store || !out_priv) return -1;
    for (size_t i = 0; i < store->opk_count; i++) {
        if (store->opks[i].opk_id == opk_id && !store->opks[i].consumed) {
            memcpy(out_priv, store->opks[i].priv, X25519_KEY_LEN);
            store->opks[i].consumed = true;
            return 0;
        }
    }
    return -1; /* Not found or already consumed */
}

int prekey_bundle_verify(const prekey_bundle_t *bundle) {
    if (!bundle) return -1;
    return prekey_verify_signed(&bundle->identity,
                                bundle->spk_id,
                                bundle->spk_classical_pub,
                                bundle->spk_pq_pub,
                                bundle->spk_signature,
                                bundle->spk_signature_len);
}

void prekey_store_wipe(prekey_store_t *store) {
    if (store) {
        crypto_secure_wipe(store, sizeof(*store));
    }
}

