#ifndef SIGNAL_TRIPLE_RATCHET_H
#define SIGNAL_TRIPLE_RATCHET_H

#include "crypto.h"
#include "double_ratchet.h"
#include "mlkem_braid.h"

typedef struct {
    double_ratchet_state_t dr;
    mlkem_braid_state_t braid;
    uint32_t active_pq_epoch;
    bool has_pending_pq_secret;
    uint8_t pending_pq_secret[MLKEM1024_SS_BYTES];
    uint64_t total_sent;
    uint64_t total_received;
} triple_ratchet_state_t;

typedef struct {
    ratchet_header_t header;
    braid_chunk_t braid_chunk;
    uint8_t iv[AES_GCM_IV_LEN];
    uint8_t tag[AES_GCM_TAG_LEN];
    size_t ciphertext_len;
    uint8_t *ciphertext;
} triple_ratchet_message_t;

#ifdef __cplusplus
extern "C" {
#endif

int triple_ratchet_init_sender(triple_ratchet_state_t *state,
                               const uint8_t *shared_master_sk,
                               const uint8_t *bob_dh_pub);

int triple_ratchet_init_receiver(triple_ratchet_state_t *state,
                                 const uint8_t *shared_master_sk,
                                 const uint8_t *bob_dh_priv,
                                 const uint8_t *bob_dh_pub);

int triple_ratchet_encrypt(triple_ratchet_state_t *state,
                           const uint8_t *plaintext, size_t plaintext_len,
                           triple_ratchet_message_t *out_msg);

int triple_ratchet_decrypt(triple_ratchet_state_t *state,
                           const triple_ratchet_message_t *in_msg,
                           uint8_t *out_plaintext,
                           size_t *out_plaintext_len);

void triple_ratchet_free_message(triple_ratchet_message_t *msg);

void triple_ratchet_wipe(triple_ratchet_state_t *state);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_TRIPLE_RATCHET_H */
