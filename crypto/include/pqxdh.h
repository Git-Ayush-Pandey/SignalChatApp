#ifndef SIGNAL_PQXDH_H
#define SIGNAL_PQXDH_H

#include "crypto.h"
#include "identity.h"
#include "prekey.h"

#define PQXDH_SK_LEN 32

typedef struct {
    identity_public_t initiator_identity;
    uint8_t ephemeral_pub[X25519_KEY_LEN];
    uint32_t spk_id;
    bool has_opk;
    uint32_t opk_id;
    uint8_t pq_ciphertext[MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t signature[MLDSA65_SIG_BYTES];
    size_t signature_len;
} pqxdh_init_message_t;

#ifdef __cplusplus
extern "C" {
#endif

/* Initiator (Alice) establishes session with Bob's bundle */
int pqxdh_initiator_handshake(const identity_keypair_t *alice_identity,
                              const prekey_bundle_t *bob_bundle,
                              uint8_t *out_master_sk,
                              pqxdh_init_message_t *out_init_msg);

/* Receiver (Bob) processes Alice's init message using his prekeys */
int pqxdh_receiver_handshake(const identity_keypair_t *bob_identity,
                             prekey_store_t *bob_store,
                             const pqxdh_init_message_t *init_msg,
                             uint8_t *out_master_sk);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_PQXDH_H */

