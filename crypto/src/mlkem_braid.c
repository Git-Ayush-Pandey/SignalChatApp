#include "mlkem_braid.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

int mlkem_braid_init(mlkem_braid_state_t *state, bool is_initiator, uint32_t start_epoch) {
    if (!state) return -1;
    memset(state, 0, sizeof(*state));

    state->current_epoch = start_epoch;
    state->is_initiator = is_initiator;

    if (is_initiator) {
        /* Initiator generates ML-KEM-1024 keypair for current epoch */
        if (crypto_mlkem1024_keypair(state->ek_buffer, state->dk_buffer) != 0) {
            return -1;
        }
        state->phase = BRAID_PHASE_SENDING_KEY;
        state->next_outgoing_chunk_idx = 0;
    } else {
        state->phase = BRAID_PHASE_IDLE;
    }

    return 0;
}

int mlkem_braid_get_outgoing_chunk(mlkem_braid_state_t *state, braid_chunk_t *out_chunk) {
    if (!state || !out_chunk) return -1;
    memset(out_chunk, 0, sizeof(*out_chunk));

    if (state->phase == BRAID_PHASE_SENDING_KEY) {
        if (state->next_outgoing_chunk_idx < BRAID_TOTAL_CHUNKS) {
            uint8_t idx = state->next_outgoing_chunk_idx;
            out_chunk->has_chunk = true;
            out_chunk->epoch = state->current_epoch;
            out_chunk->phase_type = 1; /* Key chunk */
            out_chunk->chunk_index = idx;
            out_chunk->total_chunks = BRAID_TOTAL_CHUNKS;
            out_chunk->chunk_len = BRAID_CHUNK_SIZE;
            memcpy(out_chunk->data, state->ek_buffer + (idx * BRAID_CHUNK_SIZE), BRAID_CHUNK_SIZE);

            state->next_outgoing_chunk_idx++;
            if (state->next_outgoing_chunk_idx == BRAID_TOTAL_CHUNKS) {
                state->phase = BRAID_PHASE_AWAITING_CT;
            }
            return 0;
        }
    } else if (state->phase == BRAID_PHASE_SENDING_CT) {
        if (state->next_outgoing_chunk_idx < BRAID_TOTAL_CHUNKS) {
            uint8_t idx = state->next_outgoing_chunk_idx;
            out_chunk->has_chunk = true;
            out_chunk->epoch = state->current_epoch;
            out_chunk->phase_type = 2; /* Ciphertext chunk */
            out_chunk->chunk_index = idx;
            out_chunk->total_chunks = BRAID_TOTAL_CHUNKS;
            out_chunk->chunk_len = BRAID_CHUNK_SIZE;
            memcpy(out_chunk->data, state->ct_buffer + (idx * BRAID_CHUNK_SIZE), BRAID_CHUNK_SIZE);

            state->next_outgoing_chunk_idx++;
            if (state->next_outgoing_chunk_idx == BRAID_TOTAL_CHUNKS) {
                state->phase = BRAID_PHASE_COMPLETE;
            }
            return 0;
        }
    }

    out_chunk->has_chunk = false;
    return 0;
}

static bool check_all_chunks(const bool *arr, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (!arr[i]) return false;
    }
    return true;
}

int mlkem_braid_process_incoming_chunk(mlkem_braid_state_t *state,
                                       const braid_chunk_t *in_chunk,
                                       bool *out_secret_ready,
                                       uint8_t *out_secret) {
    if (!state || !in_chunk || !out_secret_ready || !out_secret) return -1;
    *out_secret_ready = false;

    if (!in_chunk->has_chunk) {
        return 0;
    }

    /* Reject chunks from wrong epoch */
    if (in_chunk->epoch != state->current_epoch) {
        return 0; /* Silently ignore or drop stale epoch chunk */
    }

    if (in_chunk->chunk_index >= BRAID_TOTAL_CHUNKS || in_chunk->chunk_len != BRAID_CHUNK_SIZE) {
        return -1; /* Malformed chunk */
    }

    if (in_chunk->phase_type == 1) {
        /* Incoming Key chunk (Responder receiving Initiator's public key) */
        if (state->is_initiator) return -1; /* Initiator doesn't receive EK */

        memcpy(state->ek_buffer + (in_chunk->chunk_index * BRAID_CHUNK_SIZE),
               in_chunk->data, BRAID_CHUNK_SIZE);
        state->received_ek_chunks[in_chunk->chunk_index] = true;

        if (check_all_chunks(state->received_ek_chunks, BRAID_TOTAL_CHUNKS)) {
            /* All EK chunks received! Encapsulate shared secret */
            uint8_t ss[MLKEM1024_SS_BYTES];
            uint8_t ct[MLKEM1024_CIPHERTEXT_BYTES];
            if (crypto_mlkem1024_encaps(ct, ss, state->ek_buffer) != 0) {
                return -1;
            }
            memcpy(state->ct_buffer, ct, MLKEM1024_CIPHERTEXT_BYTES);
            memcpy(state->derived_secret, ss, MLKEM1024_SS_BYTES);
            state->has_new_secret = true;

            memcpy(out_secret, ss, MLKEM1024_SS_BYTES);
            *out_secret_ready = true;

            /* Start streaming ciphertext chunks back to Initiator */
            state->phase = BRAID_PHASE_SENDING_CT;
            state->next_outgoing_chunk_idx = 0;
            crypto_secure_wipe(ss, sizeof(ss));
        }
    } else if (in_chunk->phase_type == 2) {
        /* Incoming Ciphertext chunk (Initiator receiving Responder's ciphertext) */
        if (!state->is_initiator) return -1;

        memcpy(state->ct_buffer + (in_chunk->chunk_index * BRAID_CHUNK_SIZE),
               in_chunk->data, BRAID_CHUNK_SIZE);
        state->received_ct_chunks[in_chunk->chunk_index] = true;

        if (check_all_chunks(state->received_ct_chunks, BRAID_TOTAL_CHUNKS)) {
            /* All CT chunks received! Decapsulate shared secret */
            uint8_t ss[MLKEM1024_SS_BYTES];
            if (crypto_mlkem1024_decaps(ss, state->ct_buffer, state->dk_buffer) != 0) {
                return -1;
            }
            memcpy(state->derived_secret, ss, MLKEM1024_SS_BYTES);
            state->has_new_secret = true;

            memcpy(out_secret, ss, MLKEM1024_SS_BYTES);
            *out_secret_ready = true;

            state->phase = BRAID_PHASE_COMPLETE;
            crypto_secure_wipe(ss, sizeof(ss));
            crypto_secure_wipe(state->dk_buffer, sizeof(state->dk_buffer));
        }
    }

    return 0;
}

int mlkem_braid_start_next_epoch(mlkem_braid_state_t *state) {
    if (!state) return -1;
    uint32_t next_epoch = state->current_epoch + 1;
    /* Alternate initiator role for balanced bidirectional ratcheting */
    bool new_initiator = !state->is_initiator;
    return mlkem_braid_init(state, new_initiator, next_epoch);
}

void mlkem_braid_wipe(mlkem_braid_state_t *state) {
    if (state) {
        crypto_secure_wipe(state, sizeof(*state));
    }
}

