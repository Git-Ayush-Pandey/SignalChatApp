#include "triple_ratchet.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

int triple_ratchet_init_sender(triple_ratchet_state_t *state,
                               const uint8_t *shared_master_sk,
                               const uint8_t *bob_dh_pub) {
    if (!state || !shared_master_sk || !bob_dh_pub) return -1;
    memset(state, 0, sizeof(*state));

    if (double_ratchet_init_sender(&state->dr, shared_master_sk, bob_dh_pub) != 0) {
        return -1;
    }

    /* Sender initiates Braid epoch 1 */
    if (mlkem_braid_init(&state->braid, true, 1) != 0) {
        triple_ratchet_wipe(state);
        return -1;
    }

    state->active_pq_epoch = 1;
    state->total_sent = 0;
    state->total_received = 0;
    return 0;
}

int triple_ratchet_init_receiver(triple_ratchet_state_t *state,
                                 const uint8_t *shared_master_sk,
                                 const uint8_t *bob_dh_priv,
                                 const uint8_t *bob_dh_pub) {
    if (!state || !shared_master_sk || !bob_dh_priv || !bob_dh_pub) return -1;
    memset(state, 0, sizeof(*state));

    if (double_ratchet_init_receiver(&state->dr, shared_master_sk, bob_dh_priv, bob_dh_pub) != 0) {
        return -1;
    }

    /* Receiver is responder in Braid epoch 1 */
    if (mlkem_braid_init(&state->braid, false, 1) != 0) {
        triple_ratchet_wipe(state);
        return -1;
    }

    state->active_pq_epoch = 1;
    state->total_sent = 0;
    state->total_received = 0;
    return 0;
}

int triple_ratchet_encrypt(triple_ratchet_state_t *state,
                           const uint8_t *plaintext, size_t plaintext_len,
                           triple_ratchet_message_t *out_msg) {
    if (!state || !out_msg) return -1;
    memset(out_msg, 0, sizeof(*out_msg));

    /* 1. Piggyback ML-KEM Braid chunk */
    if (mlkem_braid_get_outgoing_chunk(&state->braid, &out_msg->braid_chunk) != 0) {
        return -1;
    }

    /* 2. Allocate ciphertext buffer */
    out_msg->ciphertext_len = plaintext_len;
    out_msg->ciphertext = plaintext_len > 0 ? (uint8_t *)malloc(plaintext_len) : NULL;
    if (plaintext_len > 0 && !out_msg->ciphertext) {
        return -1;
    }

    /* 3. Encrypt payload via Double Ratchet */
    if (double_ratchet_encrypt(&state->dr,
                               plaintext, plaintext_len,
                               &out_msg->header,
                               out_msg->iv,
                               out_msg->ciphertext,
                               out_msg->tag) != 0) {
        if (out_msg->ciphertext) free(out_msg->ciphertext);
        out_msg->ciphertext = NULL;
        return -1;
    }

    state->total_sent++;
    return 0;
}

int triple_ratchet_decrypt(triple_ratchet_state_t *state,
                           const triple_ratchet_message_t *in_msg,
                           uint8_t *out_plaintext,
                           size_t *out_plaintext_len) {
    if (!state || !in_msg || !out_plaintext || !out_plaintext_len) return -1;

    /* 1. Decrypt payload via Double Ratchet */
    if (double_ratchet_decrypt(&state->dr,
                               &in_msg->header,
                               in_msg->iv,
                               in_msg->ciphertext, in_msg->ciphertext_len,
                               in_msg->tag,
                               out_plaintext) != 0) {
        return -1; /* Decryption or authentication failed */
    }
    *out_plaintext_len = in_msg->ciphertext_len;

    /* 2. Process piggybacked ML-KEM Braid chunk */
    bool secret_ready = false;
    uint8_t derived_secret[MLKEM1024_SS_BYTES];
    if (mlkem_braid_process_incoming_chunk(&state->braid,
                                           &in_msg->braid_chunk,
                                           &secret_ready,
                                           derived_secret) != 0) {
        /* Braid chunk error shouldn't crash plaintext if payload decrypted */
    }

    /* 3. If post-quantum shared secret derived, advance epoch and state */
    if (secret_ready) {
        state->active_pq_epoch = state->braid.current_epoch;
        memcpy(state->pending_pq_secret, derived_secret, MLKEM1024_SS_BYTES);
        state->has_pending_pq_secret = true;
        crypto_secure_wipe(derived_secret, sizeof(derived_secret));
    }

    state->total_received++;
    return 0;
}

void triple_ratchet_free_message(triple_ratchet_message_t *msg) {
    if (msg) {
        if (msg->ciphertext) {
            free(msg->ciphertext);
            msg->ciphertext = NULL;
        }
        msg->ciphertext_len = 0;
    }
}

void triple_ratchet_wipe(triple_ratchet_state_t *state) {
    if (state) {
        double_ratchet_wipe(&state->dr);
        mlkem_braid_wipe(&state->braid);
        crypto_secure_wipe(state, sizeof(*state));
    }
}
