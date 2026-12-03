#ifndef SIGNAL_SESSION_H
#define SIGNAL_SESSION_H

#include "crypto.h"
#include "identity.h"
#include "prekey.h"
#include "pqxdh.h"
#include "triple_ratchet.h"

#define MAX_SESSIONS 32

typedef struct {
    char peer_id[64];
    identity_public_t peer_identity;
    char safety_number[SAFETY_NUMBER_STR_LEN];
    triple_ratchet_state_t tr_state;
    uint64_t established_at;
    uint64_t last_activity_at;
    bool is_active;
} session_t;

typedef struct {
    identity_keypair_t my_identity;
    prekey_store_t prekey_store;
    session_t sessions[MAX_SESSIONS];
    size_t session_count;
} client_vault_t;

#ifdef __cplusplus
extern "C" {
#endif

int session_init_outbound(session_t *session,
                          const char *peer_id,
                          const identity_keypair_t *my_identity,
                          const prekey_bundle_t *peer_bundle,
                          pqxdh_init_message_t *out_init_msg);

int session_init_inbound(session_t *session,
                         const char *peer_id,
                         const identity_keypair_t *my_identity,
                         prekey_store_t *my_prekey_store,
                         const pqxdh_init_message_t *in_init_msg);

int session_encrypt(session_t *session,
                    const uint8_t *plaintext, size_t plaintext_len,
                    triple_ratchet_message_t *out_msg);

int session_decrypt(session_t *session,
                    const triple_ratchet_message_t *in_msg,
                    uint8_t *out_plaintext,
                    size_t *out_plaintext_len);

void session_wipe(session_t *session);

/* Client Vault operations */
int vault_init(client_vault_t *vault);
session_t *vault_get_session(client_vault_t *vault, const char *peer_id);
session_t *vault_create_session(client_vault_t *vault, const char *peer_id);
int vault_save_to_file(const client_vault_t *vault, const char *filepath, const char *password);
int vault_load_from_file(client_vault_t *vault, const char *filepath, const char *password);
void vault_wipe(client_vault_t *vault);

#ifdef __cplusplus
}
#endif

#endif /* SIGNAL_SESSION_H */

