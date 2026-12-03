#include "identity.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

int identity_generate(identity_keypair_t *keypair) {
    if (!keypair) return -1;
    if (crypto_x25519_keypair(keypair->classical_pub, keypair->classical_priv) != 0) {
        return -1;
    }
    if (crypto_mldsa65_keypair(keypair->pq_pub, keypair->pq_priv) != 0) {
        crypto_secure_wipe(keypair, sizeof(*keypair));
        return -1;
    }
    return 0;
}

int identity_get_public(const identity_keypair_t *keypair, identity_public_t *pub) {
    if (!keypair || !pub) return -1;
    memcpy(pub->classical_pub, keypair->classical_pub, X25519_KEY_LEN);
    memcpy(pub->pq_pub, keypair->pq_pub, MLDSA65_PUBLICKEY_BYTES);
    return 0;
}

int identity_compute_fingerprint(const identity_public_t *pub, uint8_t *fingerprint) {
    if (!pub || !fingerprint) return -1;
    /* Hash classical_pub || pq_pub using SHA-512 */
    size_t combined_len = X25519_KEY_LEN + MLDSA65_PUBLICKEY_BYTES;
    uint8_t *buf = (uint8_t *)malloc(combined_len);
    if (!buf) return -1;

    memcpy(buf, pub->classical_pub, X25519_KEY_LEN);
    memcpy(buf + X25519_KEY_LEN, pub->pq_pub, MLDSA65_PUBLICKEY_BYTES);

    int ret = crypto_sha512(buf, combined_len, fingerprint);
    free(buf);
    return ret;
}

int identity_compute_safety_number(const identity_public_t *a,
                                   const identity_public_t *b,
                                   char *safety_number_str,
                                   size_t str_len) {
    if (!a || !b || !safety_number_str || str_len < SAFETY_NUMBER_STR_LEN) return -1;

    /* Sort deterministic order of user keys for symmetric safety number */
    const identity_public_t *first = a;
    const identity_public_t *second = b;
    if (memcmp(a->classical_pub, b->classical_pub, X25519_KEY_LEN) > 0) {
        first = b;
        second = a;
    }

    size_t entry_len = X25519_KEY_LEN + MLDSA65_PUBLICKEY_BYTES;
    size_t total_len = entry_len * 2;
    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (!buf) return -1;

    memcpy(buf, first->classical_pub, X25519_KEY_LEN);
    memcpy(buf + X25519_KEY_LEN, first->pq_pub, MLDSA65_PUBLICKEY_BYTES);
    memcpy(buf + entry_len, second->classical_pub, X25519_KEY_LEN);
    memcpy(buf + entry_len + X25519_KEY_LEN, second->pq_pub, MLDSA65_PUBLICKEY_BYTES);

    uint8_t hash[SHA512_DIGEST_LEN];
    int ret = crypto_sha512(buf, total_len, hash);
    free(buf);
    if (ret != 0) return -1;

    /* Format 12 chunks of 5 digits each from hash = 60 digits total (like Signal) */
    char temp[128];
    int offset = 0;
    for (int i = 0; i < 12; i++) {
        uint32_t val = ((uint32_t)hash[i * 4] << 24) |
                       ((uint32_t)hash[i * 4 + 1] << 16) |
                       ((uint32_t)hash[i * 4 + 2] << 8) |
                       ((uint32_t)hash[i * 4 + 3]);
        uint32_t chunk = val % 100000;
        offset += snprintf(temp + offset, sizeof(temp) - offset, "%05u%s", chunk, (i < 11) ? " " : "");
    }

    if ((size_t)offset >= str_len) return -1;
    strncpy(safety_number_str, temp, str_len);
    return 0;
}

void identity_wipe(identity_keypair_t *keypair) {
    if (keypair) {
        crypto_secure_wipe(keypair, sizeof(*keypair));
    }
}

