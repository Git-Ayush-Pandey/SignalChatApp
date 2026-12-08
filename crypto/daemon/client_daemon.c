#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <time.h>

#include "../include/crypto.h"
#include "../include/identity.h"
#include "../include/prekey.h"
#include "../include/pqxdh.h"
#include "../include/double_ratchet.h"
#include "../include/mlkem_braid.h"
#include "../include/triple_ratchet.h"
#include "../include/session.h"
#include "../include/message.h"

#define DEFAULT_PORT 5005
#define MAX_CLIENT_PROFILES 128

typedef struct {
    char username[64];
    char password[128];
    client_vault_t *vault;
    bool is_unlocked;
} client_profile_t;

static client_profile_t g_profiles[MAX_CLIENT_PROFILES];
static size_t g_profile_count = 0;

static void get_vault_path(const char *username, char *out_path, size_t max_len) {
    CreateDirectoryA("vaults", NULL);
    snprintf(out_path, max_len, "vaults/%s.vault", username);
}

static bool vault_file_exists(const char *username) {
    char path[256];
    get_vault_path(username, path, sizeof(path));
    FILE *f = fopen(path, "rb");
    if (f) {
        fclose(f);
        return true;
    }
    return false;
}

static int save_profile_vault(client_profile_t *p) {
    if (!p || !p->vault || !p->is_unlocked) return -1;
    if (strlen(p->password) == 0) {
        strncpy(p->password, "SignalDefaultVaultKey_2026!", sizeof(p->password) - 1);
    }
    char path[256];
    get_vault_path(p->username, path, sizeof(path));
    int rc = vault_save_to_file(p->vault, path, p->password);
    if (rc == 0) {
        printf("[VAULT] Successfully persisted vault for user '%s' to '%s'\n", p->username, path);
    } else {
        printf("[VAULT] Error persisting vault for user '%s' (rc=%d)\n", p->username, rc);
    }
    fflush(stdout);
    return rc;
}

static int load_profile_vault(client_profile_t *p, const char *password) {
    if (!p || !p->vault || !password) return -1;
    char path[256];
    get_vault_path(p->username, path, sizeof(path));
    int rc = vault_load_from_file(p->vault, path, password);
    if (rc == 0) {
        p->is_unlocked = true;
        strncpy(p->password, password, sizeof(p->password) - 1);
        printf("[VAULT] Successfully unlocked and loaded vault for user '%s'\n", p->username);
    } else {
        printf("[VAULT] Failed to unlock vault for user '%s' (rc=%d)\n", p->username, rc);
    }
    fflush(stdout);
    return rc;
}

static client_profile_t *get_or_create_profile(const char *username) {
    if (!username || strlen(username) == 0) username = "default";
    for (size_t i = 0; i < g_profile_count; i++) {
        if (strcmp(g_profiles[i].username, username) == 0) {
            return &g_profiles[i];
        }
    }
    if (g_profile_count >= MAX_CLIENT_PROFILES) return NULL;
    client_profile_t *p = &g_profiles[g_profile_count++];
    memset(p, 0, sizeof(*p));
    strncpy(p->username, username, sizeof(p->username) - 1);
    p->vault = (client_vault_t *)malloc(sizeof(client_vault_t));
    memset(p->vault, 0, sizeof(client_vault_t));
    p->is_unlocked = false;
    return p;
}

static void send_http_response(SOCKET sock, int status_code, const char *status_text,
                               const char *content_type, const char *body) {
    char header[1024];
    size_t body_len = body ? strlen(body) : 0;
    int header_len = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type, X-User-Profile\r\n"
        "Access-Control-Allow-Private-Network: true\r\n"
        "Connection: close\r\n\r\n",
        status_code, status_text, content_type, body_len);

    send(sock, header, header_len, 0);
    if (body_len > 0) {
        send(sock, body, (int)body_len, 0);
    }
}

static int json_extract_field(const char *json, const char *key, char *out_val, size_t max_len) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '\"') {
        p++;
        size_t i = 0;
        while (*p && *p != '\"' && i < max_len - 1) {
            if (*p == '\\' && *(p + 1)) p++;
            out_val[i++] = *p++;
        }
        out_val[i] = '\0';
        return 0;
    } else {
        size_t i = 0;
        while (*p && *p != ',' && *p != '}' && *p != ']' && *p != '\r' && *p != '\n' && i < max_len - 1) {
            out_val[i++] = *p++;
        }
        out_val[i] = '\0';
        return 0;
    }
}

static void json_escape(const char *src, size_t src_len, char *dst, size_t dst_max) {
    size_t j = 0;
    for (size_t i = 0; i < src_len && j < dst_max - 2; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"') {
            if (j + 2 < dst_max) { dst[j++] = '\\'; dst[j++] = '"'; }
        } else if (c == '\\') {
            if (j + 2 < dst_max) { dst[j++] = '\\'; dst[j++] = '\\'; }
        } else if (c == '\b') {
            if (j + 2 < dst_max) { dst[j++] = '\\'; dst[j++] = 'b'; }
        } else if (c == '\f') {
            if (j + 2 < dst_max) { dst[j++] = '\\'; dst[j++] = 'f'; }
        } else if (c == '\n') {
            if (j + 2 < dst_max) { dst[j++] = '\\'; dst[j++] = 'n'; }
        } else if (c == '\r') {
            if (j + 2 < dst_max) { dst[j++] = '\\'; dst[j++] = 'r'; }
        } else if (c == '\t') {
            if (j + 2 < dst_max) { dst[j++] = '\\'; dst[j++] = 't'; }
        } else if (c < 32) {
            int n = snprintf(dst + j, dst_max - j, "\\u%04x", c);
            if (n > 0) j += n;
        } else {
            dst[j++] = c;
        }
    }
    dst[j] = '\0';
}

static void dispatch_request(SOCKET sock, const char *req_buf) {
    char method[16] = {0};
    char path[256] = {0};
    sscanf(req_buf, "%15s %255s", method, path);

    /* Handle CORS preflight */
    if (strcmp(method, "OPTIONS") == 0) {
        send_http_response(sock, 204, "No Content", "text/plain", "");
        return;
    }

    /* Extract user profile from header or query param */
    char username[64] = "default";
    const char *prof_hdr = strstr(req_buf, "X-User-Profile:");
    if (prof_hdr) {
        prof_hdr += 15;
        while (*prof_hdr == ' ') prof_hdr++;
        sscanf(prof_hdr, "%63s", username);
    }
    const char *q = strstr(path, "username=");
    if (q) {
        sscanf(q + 9, "%63[^& \t\r\n]", username);
    }

    printf("[DAEMON] %s %s (user: %s)\n", method, path, username);
    fflush(stdout);

    client_profile_t *prof = get_or_create_profile(username);
    if (!prof) {
        send_http_response(sock, 503, "Service Unavailable", "application/json", "{\"error\":\"Max active profiles reached\"}");
        return;
    }

    /* Body pointer */
    const char *body = strstr(req_buf, "\r\n\r\n");
    if (body) body += 4;
    else body = "";

    /* Route: POST /api/vault/unlock */
    if (strncmp(path, "/api/vault/unlock", 17) == 0) {
        char password[128] = {0};
        json_extract_field(body, "password", password, sizeof(password));
        if (strlen(password) == 0) {
            strncpy(password, "SignalDefaultVaultKey_2026!", sizeof(password) - 1);
        }

        if (vault_file_exists(prof->username)) {
            int rc = load_profile_vault(prof, password);
            if (rc == 0) {
                char resp[256];
                snprintf(resp, sizeof(resp), "{\"status\":\"unlocked\",\"exists\":true,\"user\":\"%s\"}", prof->username);
                send_http_response(sock, 200, "OK", "application/json", resp);
                return;
            } else if (rc == -2) {
                send_http_response(sock, 401, "Unauthorized", "application/json", "{\"error\":\"Invalid vault password or corrupted vault\"}");
                return;
            } else {
                send_http_response(sock, 500, "Error", "application/json", "{\"error\":\"Failed to load vault file\"}");
                return;
            }
        } else {
            vault_init(prof->vault);
            prof->is_unlocked = true;
            strncpy(prof->password, password, sizeof(prof->password) - 1);
            save_profile_vault(prof);
            char resp[256];
            snprintf(resp, sizeof(resp), "{\"status\":\"unlocked\",\"exists\":false,\"user\":\"%s\"}", prof->username);
            send_http_response(sock, 200, "OK", "application/json", resp);
            return;
        }
    }

    /* Route: POST /api/vault/lock */
    if (strncmp(path, "/api/vault/lock", 15) == 0) {
        save_profile_vault(prof);
        vault_wipe(prof->vault);
        prof->is_unlocked = false;
        memset(prof->password, 0, sizeof(prof->password));
        send_http_response(sock, 200, "OK", "application/json", "{\"status\":\"locked\"}");
        return;
    }

    /* Route: GET /api/vault/status */
    if (strncmp(path, "/api/vault/status", 17) == 0) {
        char resp[256];
        snprintf(resp, sizeof(resp), "{\"user\":\"%s\",\"exists\":%s,\"unlocked\":%s}",
                 prof->username, vault_file_exists(prof->username) ? "true" : "false",
                 prof->is_unlocked ? "true" : "false");
        send_http_response(sock, 200, "OK", "application/json", resp);
        return;
    }

    /* Route: POST /api/vault/reset */
    if (strncmp(path, "/api/vault/reset", 16) == 0) {
        char path_buf[256];
        get_vault_path(prof->username, path_buf, sizeof(path_buf));
        remove(path_buf);
        vault_wipe(prof->vault);
        prof->is_unlocked = false;
        memset(prof->password, 0, sizeof(prof->password));
        send_http_response(sock, 200, "OK", "application/json", "{\"status\":\"vault_reset_completed\"}");
        return;
    }

    /* Route: GET /api/status */
    if (strncmp(path, "/api/status", 11) == 0) {
        char resp[512];
        snprintf(resp, sizeof(resp),
            "{\"status\":\"ok\",\"engine\":\"Signal-PQ-C\",\"version\":\"1.0.0\","
            "\"primitives\":{\"classical_dh\":\"X25519\",\"post_quantum_kem\":\"ML-KEM-1024\","
            "\"post_quantum_sig\":\"ML-DSA-65\",\"aead\":\"AES-256-GCM\",\"kdf\":\"HKDF-SHA-512\"},"
            "\"user\":\"%s\",\"unlocked\":%s}",
            prof->username, prof->is_unlocked ? "true" : "false");
        send_http_response(sock, 200, "OK", "application/json", resp);
        return;
    }

    /* Ensure vault is unlocked for cryptographic operations */
    if (!prof->is_unlocked) {
        if (vault_file_exists(prof->username)) {
            send_http_response(sock, 403, "Forbidden", "application/json", "{\"error\":\"Vault is locked. Unlock via /api/vault/unlock first.\"}");
            return;
        } else {
            vault_init(prof->vault);
            prof->is_unlocked = true;
            strncpy(prof->password, "SignalDefaultVaultKey_2026!", sizeof(prof->password) - 1);
            save_profile_vault(prof);
        }
    }

    /* Route: GET /api/vault/bundle */
    if (strncmp(path, "/api/vault/bundle", 17) == 0) {
        prekey_bundle_t bundle;
        if (prekey_store_get_bundle(&prof->vault->prekey_store, &prof->vault->my_identity, &bundle) != 0) {
            send_http_response(sock, 500, "Error", "application/json", "{\"error\":\"Failed to get bundle\"}");
            return;
        }

        char *b64_ik_classical = crypto_base64_encode(bundle.identity.classical_pub, X25519_KEY_LEN);
        char *b64_ik_pq = crypto_base64_encode(bundle.identity.pq_pub, MLDSA65_PUBLICKEY_BYTES);
        char *b64_spk_classical = crypto_base64_encode(bundle.spk_classical_pub, X25519_KEY_LEN);
        char *b64_spk_pq = crypto_base64_encode(bundle.spk_pq_pub, MLKEM1024_PUBLICKEY_BYTES);
        char *b64_spk_sig = crypto_base64_encode(bundle.spk_signature, bundle.spk_signature_len);
        char *b64_opk = bundle.has_opk ? crypto_base64_encode(bundle.opk_pub, X25519_KEY_LEN) : strdup("");

        size_t resp_sz = 32768;
        char *resp = (char *)malloc(resp_sz);
        snprintf(resp, resp_sz,
            "{\n"
            "  \"user_id\": \"%s\",\n"
            "  \"identity_key\": \"%s\",\n"
            "  \"post_quantum_identity_key\": \"%s\",\n"
            "  \"signed_prekey\": {\n"
            "    \"spk_id\": %u,\n"
            "    \"classical_pub\": \"%s\",\n"
            "    \"pq_pub\": \"%s\",\n"
            "    \"signature\": \"%s\"\n"
            "  },\n"
            "  \"one_time_prekey\": {\n"
            "    \"has_opk\": %s,\n"
            "    \"opk_id\": %u,\n"
            "    \"pub\": \"%s\"\n"
            "  }\n"
            "}",
            prof->username,
            b64_ik_classical,
            b64_ik_pq,
            bundle.spk_id,
            b64_spk_classical,
            b64_spk_pq,
            b64_spk_sig,
            bundle.has_opk ? "true" : "false",
            bundle.opk_id,
            b64_opk
        );

        free(b64_ik_classical); free(b64_ik_pq); free(b64_spk_classical);
        free(b64_spk_pq); free(b64_spk_sig); free(b64_opk);

        send_http_response(sock, 200, "OK", "application/json", resp);
        free(resp);
        return;
    }

    /* Route: POST /api/session/initiate */
    if (strncmp(path, "/api/session/initiate", 21) == 0) {
        char peer_id[64] = {0};
        json_extract_field(body, "peer_id", peer_id, sizeof(peer_id));

        char b64_ik_c[128] = {0};
        char *b64_ik_pq = (char *)malloc(4096);
        char b64_spk_c[128] = {0};
        char *b64_spk_pq = (char *)malloc(4096);
        char *b64_spk_sig = (char *)malloc(8192);

        json_extract_field(body, "identity_key", b64_ik_c, sizeof(b64_ik_c));
        json_extract_field(body, "post_quantum_identity_key", b64_ik_pq, 4096);
        json_extract_field(body, "classical_pub", b64_spk_c, sizeof(b64_spk_c));
        json_extract_field(body, "pq_pub", b64_spk_pq, 4096);
        json_extract_field(body, "signature", b64_spk_sig, 8192);

        char opk_val[128] = {0};
        json_extract_field(body, "pub", opk_val, sizeof(opk_val));

        prekey_bundle_t peer_bundle;
        memset(&peer_bundle, 0, sizeof(peer_bundle));

        size_t l1 = X25519_KEY_LEN; crypto_base64_decode(b64_ik_c, peer_bundle.identity.classical_pub, &l1);
        size_t l2 = MLDSA65_PUBLICKEY_BYTES; crypto_base64_decode(b64_ik_pq, peer_bundle.identity.pq_pub, &l2);
        size_t l3 = X25519_KEY_LEN; crypto_base64_decode(b64_spk_c, peer_bundle.spk_classical_pub, &l3);
        size_t l4 = MLKEM1024_PUBLICKEY_BYTES; crypto_base64_decode(b64_spk_pq, peer_bundle.spk_pq_pub, &l4);
        size_t l5 = MLDSA65_SIG_BYTES; crypto_base64_decode(b64_spk_sig, peer_bundle.spk_signature, &l5);
        peer_bundle.spk_signature_len = l5;

        char spk_id_str[32] = {0};
        json_extract_field(body, "spk_id", spk_id_str, sizeof(spk_id_str));
        peer_bundle.spk_id = atoi(spk_id_str);

        if (strlen(opk_val) > 0) {
            peer_bundle.has_opk = true;
            char opk_id_str[32] = {0};
            json_extract_field(body, "opk_id", opk_id_str, sizeof(opk_id_str));
            peer_bundle.opk_id = atoi(opk_id_str);
            size_t l6 = X25519_KEY_LEN;
            crypto_base64_decode(opk_val, peer_bundle.opk_pub, &l6);
        }

        free(b64_ik_pq); free(b64_spk_pq); free(b64_spk_sig);

        session_t *sess = vault_create_session(prof->vault, peer_id);
        if (!sess) {
            send_http_response(sock, 500, "Error", "application/json", "{\"error\":\"Max sessions reached\"}");
            return;
        }

        pqxdh_init_message_t init_msg;
        if (session_init_outbound(sess, peer_id, &prof->vault->my_identity, &peer_bundle, &init_msg) != 0) {
            send_http_response(sock, 400, "Error", "application/json", "{\"error\":\"PQXDH initiator handshake failed\"}");
            return;
        }

        char sender_id[64] = {0};
        json_extract_field(body, "sender_id", sender_id, sizeof(sender_id));
        if (strlen(sender_id) == 0) strncpy(sender_id, prof->username, sizeof(sender_id) - 1);

        /* Package initial message envelope */
        message_envelope_t env;
        memset(&env, 0, sizeof(env));
        env.type = MSG_TYPE_HANDSHAKE_INIT;
        strncpy(env.sender_id, sender_id, sizeof(env.sender_id) - 1);
        strncpy(env.receiver_id, peer_id, sizeof(env.receiver_id) - 1);
        env.timestamp = (uint64_t)time(NULL) * 1000ULL;
        memcpy(&env.init_msg, &init_msg, sizeof(init_msg));

        /* Encrypt empty initial message */
        session_encrypt(sess, (const uint8_t *)"HANDSHAKE_INIT", 14, &env.ratchet_msg);

        /* Persist updated session and ratchet state to encrypted vault */
        save_profile_vault(prof);

        char *env_json = message_serialize_envelope(&env);
        message_free_envelope(&env);

        size_t resp_len = strlen(env_json) + 512;
        char *resp = (char *)malloc(resp_len);
        snprintf(resp, resp_len,
            "{\n"
            "  \"status\": \"session_established\",\n"
            "  \"peer_id\": \"%s\",\n"
            "  \"safety_number\": \"%s\",\n"
            "  \"envelope\": %s\n"
            "}",
            peer_id, sess->safety_number, env_json);
        free(env_json);

        send_http_response(sock, 200, "OK", "application/json", resp);
        free(resp);
        return;
    }

    /* Route: POST /api/session/receive_init */
    if (strncmp(path, "/api/session/receive_init", 25) == 0) {
        message_envelope_t env;
        if (message_deserialize_envelope(body, &env) != 0 || env.type != MSG_TYPE_HANDSHAKE_INIT) {
            send_http_response(sock, 400, "Error", "application/json", "{\"error\":\"Invalid handshake envelope\"}");
            return;
        }

        char peer_id[64] = {0};
        const char *pq = strstr(path, "peer_id=");
        if (pq) sscanf(pq + 8, "%63[^& \t\r\n]", peer_id);
        if (strlen(peer_id) == 0) json_extract_field(body, "peer_id", peer_id, sizeof(peer_id));
        if (strlen(peer_id) == 0) strncpy(peer_id, env.sender_id, sizeof(peer_id) - 1);

        session_t *sess = vault_create_session(prof->vault, peer_id);
        if (!sess) {
            message_free_envelope(&env);
            send_http_response(sock, 500, "Error", "application/json", "{\"error\":\"Max sessions reached\"}");
            return;
        }

        if (session_init_inbound(sess, peer_id, &prof->vault->my_identity,
                                 &prof->vault->prekey_store, &env.init_msg) != 0) {
            message_free_envelope(&env);
            send_http_response(sock, 400, "Error", "application/json", "{\"error\":\"PQXDH receiver handshake failed\"}");
            return;
        }

        uint8_t pt[1024];
        size_t pt_len = 0;
        session_decrypt(sess, &env.ratchet_msg, pt, &pt_len);
        message_free_envelope(&env);

        /* Persist updated session and receiving ratchet state to encrypted vault */
        save_profile_vault(prof);

        char resp[512];
        snprintf(resp, sizeof(resp),
            "{\"status\":\"session_accepted\",\"peer_id\":\"%s\",\"safety_number\":\"%s\"}",
            sess->peer_id, sess->safety_number);
        send_http_response(sock, 200, "OK", "application/json", resp);
        return;
    }

    /* Route: POST /api/message/encrypt */
    if (strncmp(path, "/api/message/encrypt", 20) == 0) {
        char peer_id[64] = {0};
        json_extract_field(body, "peer_id", peer_id, sizeof(peer_id));

        char sender_id[64] = {0};
        json_extract_field(body, "sender_id", sender_id, sizeof(sender_id));
        if (strlen(sender_id) == 0) strncpy(sender_id, prof->username, sizeof(sender_id) - 1);

        char plaintext[16384] = {0};
        json_extract_field(body, "plaintext", plaintext, sizeof(plaintext));

        session_t *sess = vault_get_session(prof->vault, peer_id);
        if (!sess) {
            send_http_response(sock, 404, "Not Found", "application/json", "{\"error\":\"No active session with peer\"}");
            return;
        }

        message_envelope_t env;
        memset(&env, 0, sizeof(env));
        env.type = MSG_TYPE_RATCHET_MESSAGE;
        strncpy(env.sender_id, sender_id, sizeof(env.sender_id) - 1);
        strncpy(env.receiver_id, peer_id, sizeof(env.receiver_id) - 1);
        env.timestamp = (uint64_t)time(NULL) * 1000ULL;

        if (session_encrypt(sess, (const uint8_t *)plaintext, strlen(plaintext), &env.ratchet_msg) != 0) {
            send_http_response(sock, 500, "Error", "application/json", "{\"error\":\"Encryption failed\"}");
            return;
        }

        /* Persist updated sending ratchet state to encrypted vault */
        save_profile_vault(prof);

        char *env_json = message_serialize_envelope(&env);
        message_free_envelope(&env);

        size_t resp_len = strlen(env_json) + 256;
        char *resp = (char *)malloc(resp_len);
        snprintf(resp, resp_len, "{\"status\":\"ok\",\"envelope\":%s}", env_json);
        free(env_json);

        send_http_response(sock, 200, "OK", "application/json", resp);
        free(resp);
        return;
    }

    /* Route: POST /api/message/decrypt */
    if (strncmp(path, "/api/message/decrypt", 20) == 0) {
        message_envelope_t env;
        if (message_deserialize_envelope(body, &env) != 0) {
            send_http_response(sock, 400, "Error", "application/json", "{\"error\":\"Malformed message envelope\"}");
            return;
        }

        char peer_id[64] = {0};
        const char *p = strstr(path, "peer_id=");
        if (p) sscanf(p + 8, "%63[^& \t\r\n]", peer_id);
        if (strlen(peer_id) == 0) json_extract_field(body, "peer_id", peer_id, sizeof(peer_id));
        if (strlen(peer_id) == 0) strncpy(peer_id, env.sender_id, sizeof(peer_id) - 1);

        session_t *sess = vault_get_session(prof->vault, peer_id);
        if (!sess && strcmp(peer_id, env.sender_id) != 0) {
            sess = vault_get_session(prof->vault, env.sender_id);
        }
        if (!sess && env.type == MSG_TYPE_HANDSHAKE_INIT) {
            sess = vault_create_session(prof->vault, peer_id);
            if (sess) {
                if (session_init_inbound(sess, peer_id, &prof->vault->my_identity,
                                         &prof->vault->prekey_store, &env.init_msg) != 0) {
                    message_free_envelope(&env);
                    send_http_response(sock, 400, "Error", "application/json", "{\"error\":\"PQXDH receiver handshake failed\"}");
                    return;
                }
            }
        }
        if (!sess) {
            message_free_envelope(&env);
            send_http_response(sock, 404, "Not Found", "application/json", "{\"error\":\"No active session with sender\"}");
            return;
        }

        size_t max_pt_sz = env.ratchet_msg.ciphertext_len + 16;
        uint8_t *pt = (uint8_t *)malloc(max_pt_sz);
        size_t pt_len = 0;

        if (session_decrypt(sess, &env.ratchet_msg, pt, &pt_len) != 0) {
            free(pt);
            message_free_envelope(&env);
            send_http_response(sock, 400, "Error", "application/json", "{\"error\":\"Decryption or authentication failed\"}");
            return;
        }
        pt[pt_len] = '\0';
        message_free_envelope(&env);

        /* Persist updated receiving ratchet state and skipped keys to encrypted vault */
        save_profile_vault(prof);

        size_t esc_sz = pt_len * 3 + 1;
        char *esc_pt = (char *)malloc(esc_sz);
        if (esc_pt) {
            json_escape((const char *)pt, pt_len, esc_pt, esc_sz);
        } else {
            esc_pt = (char *)pt;
        }

        size_t resp_sz = strlen(esc_pt) + 512;
        char *resp = (char *)malloc(resp_sz);
        snprintf(resp, resp_sz,
            "{\n"
            "  \"status\": \"ok\",\n"
            "  \"peer_id\": \"%s\",\n"
            "  \"plaintext\": \"%s\",\n"
            "  \"active_pq_epoch\": %u,\n"
            "  \"safety_number\": \"%s\"\n"
            "}",
            sess->peer_id, esc_pt, sess->tr_state.active_pq_epoch, sess->safety_number);
        if (esc_pt != (char *)pt) free(esc_pt);
        free(pt);

        send_http_response(sock, 200, "OK", "application/json", resp);
        free(resp);
        return;
    }

    /* Route: GET /api/session/info */
    if (strncmp(path, "/api/session/info", 17) == 0) {
        char peer_id[64] = {0};
        const char *p = strstr(path, "peer_id=");
        if (p) sscanf(p + 8, "%63[^& \t\r\n]", peer_id);

        session_t *sess = vault_get_session(prof->vault, peer_id);
        if (!sess) {
            send_http_response(sock, 404, "Not Found", "application/json", "{\"error\":\"Session not found\"}");
            return;
        }

        uint8_t fp[64];
        identity_compute_fingerprint(&sess->peer_identity, fp);
        char *hex_fp = crypto_hex_encode(fp, 32);

        char resp[1024];
        snprintf(resp, sizeof(resp),
            "{\n"
            "  \"peer_id\": \"%s\",\n"
            "  \"is_active\": %s,\n"
            "  \"safety_number\": \"%s\",\n"
            "  \"peer_fingerprint\": \"%s\",\n"
            "  \"protocol\": \"PQXDH + ML-DSA-65 + Triple Ratchet (Double Ratchet + ML-KEM Braid)\",\n"
            "  \"active_pq_epoch\": %u,\n"
            "  \"total_sent\": %llu,\n"
            "  \"total_received\": %llu,\n"
            "  \"ratchet_ns\": %u,\n"
            "  \"ratchet_nr\": %u\n"
            "}",
            sess->peer_id,
            sess->is_active ? "true" : "false",
            sess->safety_number,
            hex_fp,
            sess->tr_state.active_pq_epoch,
            (unsigned long long)sess->tr_state.total_sent,
            (unsigned long long)sess->tr_state.total_received,
            sess->tr_state.dr.ns,
            sess->tr_state.dr.nr
        );
        free(hex_fp);

        send_http_response(sock, 200, "OK", "application/json", resp);
        return;
    }

    /* Fallback */
    send_http_response(sock, 404, "Not Found", "application/json", "{\"error\":\"Route not found\"}");
}

static void handle_client(SOCKET sock) {
    size_t buf_cap = 131072;
    char *req_buf = (char *)malloc(buf_cap);
    if (!req_buf) return;

    size_t total_read = 0;
    for (;;) {
        if (total_read >= buf_cap - 1) {
            buf_cap *= 2;
            char *tmp = (char *)realloc(req_buf, buf_cap);
            if (!tmp) { free(req_buf); return; }
            req_buf = tmp;
        }
        int n = recv(sock, req_buf + total_read, (int)(buf_cap - 1 - total_read), 0);
        if (n <= 0) {
            if (total_read == 0) { free(req_buf); return; }
            break;
        }
        total_read += n;
        req_buf[total_read] = '\0';

        char *hdr_end = strstr(req_buf, "\r\n\r\n");
        if (hdr_end) {
            size_t header_len = (hdr_end - req_buf) + 4;
            const char *cl = strstr(req_buf, "Content-Length:");
            if (!cl) cl = strstr(req_buf, "content-length:");
            if (cl) {
                size_t content_len = (size_t)atol(cl + 15);
                if (total_read >= header_len + content_len) break;
                if (header_len + content_len + 1 > buf_cap) {
                    buf_cap = header_len + content_len + 256;
                    char *tmp = (char *)realloc(req_buf, buf_cap);
                    if (!tmp) { free(req_buf); return; }
                    req_buf = tmp;
                }
            } else {
                break;
            }
        }
    }
    req_buf[total_read] = '\0';

    dispatch_request(sock, req_buf);
    free(req_buf);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    int port = DEFAULT_PORT;
    if (argc > 1) {
        port = atoi(argv[1]);
        if (port <= 0) port = DEFAULT_PORT;
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    SOCKET server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock == INVALID_SOCKET) {
        fprintf(stderr, "Socket creation failed\n");
        WSACleanup();
        return 1;
    }

    int opt = 1;
    setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in server_addr;
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    server_addr.sin_port = htons(port);

    if (bind(server_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) == SOCKET_ERROR) {
        fprintf(stderr, "Bind failed on port %d: %d\n", port, WSAGetLastError());
        closesocket(server_sock);
        WSACleanup();
        return 1;
    }

    if (listen(server_sock, 10) == SOCKET_ERROR) {
        fprintf(stderr, "Listen failed\n");
        closesocket(server_sock);
        WSACleanup();
        return 1;
    }

    printf("===============================================================\n");
    printf("   SIGNAL QUANTUM-SECURE CLIENT CRYPTOGRAPHIC ENGINE (C)       \n");
    printf("   Status: Running on http://127.0.0.1:%d                      \n", port);
    printf("   Primitives: X25519, ML-KEM-1024, ML-DSA-65, AES-256-GCM     \n");
    printf("   Protocols: PQXDH, Double Ratchet, ML-KEM Braid, TR          \n");
    printf("===============================================================\n");

    while (1) {
        struct sockaddr_in client_addr;
        int client_len = sizeof(client_addr);
        SOCKET client_sock = accept(server_sock, (struct sockaddr *)&client_addr, &client_len);
        if (client_sock != INVALID_SOCKET) {
            handle_client(client_sock);
            closesocket(client_sock);
        }
    }

    closesocket(server_sock);
    WSACleanup();
    return 0;
}
