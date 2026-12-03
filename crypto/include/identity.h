#ifndef SIGNAL_IDENTITY_H
#define SIGNAL_IDENTITY_H

#include "crypto.h"

#define IDENTITY_FINGERPRINT_LEN 64
#define SAFETY_NUMBER_STR_LEN 128 /* 60 digits formatted: "12345 67890 ..." */

typedef struct {
    uint8_t classical_pub[X25519_KEY_LEN];
    uint8_t classical_priv[X25519_KEY_LEN];
    uint8_t pq_pub[MLDSA65_PUBLICKEY_BYTES];
    uint8_t pq_priv[MLDSA65_SECRETKEY_BYTES];
} identity_keypair_t;

typedef struct {
    uint8_t classical_pub[X25519_KEY_LEN];
    uint8_t pq_pub[MLDSA65_PUBLICKEY_BYTES];
} identity_public_t;

#ifdef __cplusplus
extern "C" {
#endif

int identity_generate(identity_keypair_t *keypair);

int identity_get_public(const identity_keypair_t *keypair, identity_public_t *pub);

int identity_compute_fingerprint(const identity_public_t *pub, uint8_t *fingerprint);

/* Compute safety number for two users (symmetric: order independent) */
int identity_compute_safety_number(const identity_public_t *a,
                                   const identity_public_t *b,
                                   char *safety_number_str,
                                   size_t str_len);

void identity_wipe(identity_keypair_t *keypair);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_IDENTITY_H */

