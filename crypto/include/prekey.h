#ifndef SIGNAL_PREKEY_H
#define SIGNAL_PREKEY_H

#include "crypto.h"
#include "identity.h"

#define MAX_OPKS 100

typedef struct {
    uint32_t spk_id;
    uint8_t classical_pub[X25519_KEY_LEN];
    uint8_t classical_priv[X25519_KEY_LEN];
    uint8_t pq_pub[MLKEM1024_PUBLICKEY_BYTES];
    uint8_t pq_priv[MLKEM1024_SECRETKEY_BYTES];
    uint8_t signature[MLDSA65_SIG_BYTES];
    size_t signature_len;
} signed_prekey_t;

typedef struct {
    uint32_t opk_id;
    uint8_t pub[X25519_KEY_LEN];
    uint8_t priv[X25519_KEY_LEN];
    bool consumed;
} one_time_prekey_t;

/* Public bundle distributed to peers via untrusted server relay */
typedef struct {
    identity_public_t identity;
    uint32_t spk_id;
    uint8_t spk_classical_pub[X25519_KEY_LEN];
    uint8_t spk_pq_pub[MLKEM1024_PUBLICKEY_BYTES];
    uint8_t spk_signature[MLDSA65_SIG_BYTES];
    size_t spk_signature_len;
    bool has_opk;
    uint32_t opk_id;
    uint8_t opk_pub[X25519_KEY_LEN];
} prekey_bundle_t;

/* Local storage of prekeys on client device */
typedef struct {
    signed_prekey_t signed_prekey;
    one_time_prekey_t opks[MAX_OPKS];
    size_t opk_count;
} prekey_store_t;

#ifdef __cplusplus
extern "C" {
#endif

int prekey_generate_signed(uint32_t spk_id,
                           const identity_keypair_t *identity,
                           signed_prekey_t *out_spk);

int prekey_verify_signed(const identity_public_t *identity,
                         uint32_t spk_id,
                         const uint8_t *classical_pub,
                         const uint8_t *pq_pub,
                         const uint8_t *signature,
                         size_t signature_len);

int prekey_store_init(prekey_store_t *store,
                      const identity_keypair_t *identity,
                      uint32_t initial_spk_id,
                      size_t num_opks);

int prekey_store_get_bundle(const prekey_store_t *store,
                            const identity_keypair_t *identity,
                            prekey_bundle_t *bundle);

int prekey_store_consume_opk(prekey_store_t *store,
                             uint32_t opk_id,
                             uint8_t *out_priv);

int prekey_bundle_verify(const prekey_bundle_t *bundle);

void prekey_store_wipe(prekey_store_t *store);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_PREKEY_H */

