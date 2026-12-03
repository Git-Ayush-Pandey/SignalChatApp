#ifndef SIGNAL_MESSAGE_H
#define SIGNAL_MESSAGE_H

#include "crypto.h"
#include "pqxdh.h"
#include "triple_ratchet.h"

typedef enum {
    MSG_TYPE_HANDSHAKE_INIT = 1,
    MSG_TYPE_RATCHET_MESSAGE = 2
} message_envelope_type_t;

typedef struct {
    message_envelope_type_t type;
    char sender_id[64];
    char receiver_id[64];
    uint64_t timestamp;

    /* Handshake Init fields (if type == MSG_TYPE_HANDSHAKE_INIT) */
    pqxdh_init_message_t init_msg;

    /* Triple Ratchet encrypted payload */
    triple_ratchet_message_t ratchet_msg;
} message_envelope_t;

#ifdef __cplusplus
extern "C" {
#endif

char *message_serialize_envelope(const message_envelope_t *env);

int message_deserialize_envelope(const char *json_str, message_envelope_t *out_env);

void message_free_envelope(message_envelope_t *env);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_MESSAGE_H */

