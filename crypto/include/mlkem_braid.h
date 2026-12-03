#ifndef SIGNAL_MLKEM_BRAID_H
#define SIGNAL_MLKEM_BRAID_H

#include "crypto.h"

#define BRAID_CHUNK_SIZE 392 /* 1568 / 4 = 392 bytes per chunk */
#define BRAID_TOTAL_CHUNKS 4

typedef enum {
    BRAID_PHASE_IDLE = 0,
    BRAID_PHASE_SENDING_KEY = 1,
    BRAID_PHASE_AWAITING_CT = 2,
    BRAID_PHASE_SENDING_CT = 3,
    BRAID_PHASE_COMPLETE = 4
} braid_phase_t;

typedef struct {
    bool has_chunk;
    uint32_t epoch;
    uint8_t phase_type; /* 1: Key chunk, 2: Ciphertext chunk */
    uint8_t chunk_index;
    uint8_t total_chunks;
    uint16_t chunk_len;
    uint8_t data[BRAID_CHUNK_SIZE];
} braid_chunk_t;

typedef struct {
    uint32_t current_epoch;
    bool is_initiator;
    braid_phase_t phase;

    /* Key buffer being sent or received */
    uint8_t ek_buffer[MLKEM1024_PUBLICKEY_BYTES];
    uint8_t dk_buffer[MLKEM1024_SECRETKEY_BYTES];
    bool received_ek_chunks[BRAID_TOTAL_CHUNKS];

    /* Ciphertext buffer being sent or received */
    uint8_t ct_buffer[MLKEM1024_CIPHERTEXT_BYTES];
    bool received_ct_chunks[BRAID_TOTAL_CHUNKS];

    /* Outgoing chunk tracking */
    uint8_t next_outgoing_chunk_idx;

    /* Newly derived post-quantum shared secret (if ready) */
    bool has_new_secret;
    uint8_t derived_secret[MLKEM1024_SS_BYTES];
} mlkem_braid_state_t;

#ifdef __cplusplus
extern "C" {
#endif

int mlkem_braid_init(mlkem_braid_state_t *state, bool is_initiator, uint32_t start_epoch);

/* Prepare next chunk to include in an outgoing message (if any) */
int mlkem_braid_get_outgoing_chunk(mlkem_braid_state_t *state, braid_chunk_t *out_chunk);

/* Process an incoming chunk received from peer */
int mlkem_braid_process_incoming_chunk(mlkem_braid_state_t *state,
                                       const braid_chunk_t *in_chunk,
                                       bool *out_secret_ready,
                                       uint8_t *out_secret);

/* Start a new braid round/epoch when previous is complete */
int mlkem_braid_start_next_epoch(mlkem_braid_state_t *state);

void mlkem_braid_wipe(mlkem_braid_state_t *state);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_MLKEM_BRAID_H */

