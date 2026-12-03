#include "message.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* Helper to extract a string value for a key in simple JSON */
static int json_get_string(const char *json, const char *key, char *out_val, size_t max_len) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '\"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '\"' && i < max_len - 1) {
        if (*p == '\\' && *(p + 1)) p++;
        out_val[i++] = *p++;
    }
    out_val[i] = '\0';
    return 0;
}

static int json_get_uint32(const char *json, const char *key, uint32_t *out_val) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    char *endptr = NULL;
    unsigned long v = strtoul(p, &endptr, 10);
    if (endptr == p) return -1;
    *out_val = (uint32_t)v;
    return 0;
}

static int json_get_uint64(const char *json, const char *key, uint64_t *out_val) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    char *endptr = NULL;
    unsigned long long v = strtoull(p, &endptr, 10);
    if (endptr == p) return -1;
    *out_val = (uint64_t)v;
    return 0;
}

static int json_get_bool(const char *json, const char *key, bool *out_val) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (strncmp(p, "true", 4) == 0) {
        *out_val = true;
        return 0;
    } else if (strncmp(p, "false", 5) == 0) {
        *out_val = false;
        return 0;
    }
    return -1;
}

char *message_serialize_envelope(const message_envelope_t *env) {
    if (!env) return NULL;

    /* Base64 encode all binary segments */
    char *b64_dhr = crypto_base64_encode(env->ratchet_msg.header.dhr, X25519_KEY_LEN);
    char *b64_iv = crypto_base64_encode(env->ratchet_msg.iv, AES_GCM_IV_LEN);
    char *b64_ct = env->ratchet_msg.ciphertext_len > 0 ?
                   crypto_base64_encode(env->ratchet_msg.ciphertext, env->ratchet_msg.ciphertext_len) :
                   strdup("");
    char *b64_tag = crypto_base64_encode(env->ratchet_msg.tag, AES_GCM_TAG_LEN);

    char *b64_braid_data = env->ratchet_msg.braid_chunk.has_chunk ?
                           crypto_base64_encode(env->ratchet_msg.braid_chunk.data, env->ratchet_msg.braid_chunk.chunk_len) :
                           strdup("");

    char *b64_init_ik_classical = NULL;
    char *b64_init_ik_pq = NULL;
    char *b64_init_ek = NULL;
    char *b64_init_pqct = NULL;
    char *b64_init_sig = NULL;

    if (env->type == MSG_TYPE_HANDSHAKE_INIT) {
        b64_init_ik_classical = crypto_base64_encode(env->init_msg.initiator_identity.classical_pub, X25519_KEY_LEN);
        b64_init_ik_pq = crypto_base64_encode(env->init_msg.initiator_identity.pq_pub, MLDSA65_PUBLICKEY_BYTES);
        b64_init_ek = crypto_base64_encode(env->init_msg.ephemeral_pub, X25519_KEY_LEN);
        b64_init_pqct = crypto_base64_encode(env->init_msg.pq_ciphertext, MLKEM1024_CIPHERTEXT_BYTES);
        b64_init_sig = crypto_base64_encode(env->init_msg.signature, env->init_msg.signature_len);
    }

    size_t alloc_sz = 32768 + (env->ratchet_msg.ciphertext_len * 2);
    char *json = (char *)malloc(alloc_sz);
    if (!json) {
        free(b64_dhr); free(b64_iv); free(b64_ct); free(b64_tag); free(b64_braid_data);
        if (b64_init_ik_classical) free(b64_init_ik_classical);
        if (b64_init_ik_pq) free(b64_init_ik_pq);
        if (b64_init_ek) free(b64_init_ek);
        if (b64_init_pqct) free(b64_init_pqct);
        if (b64_init_sig) free(b64_init_sig);
        return NULL;
    }

    int offset = 0;
    offset += snprintf(json + offset, alloc_sz - offset,
        "{\n"
        "  \"protocol_version\": 1,\n"
        "  \"type\": %d,\n"
        "  \"sender_id\": \"%s\",\n"
        "  \"receiver_id\": \"%s\",\n"
        "  \"timestamp\": %llu,\n"
        "  \"ratchet\": {\n"
        "    \"dhr\": \"%s\",\n"
        "    \"pn\": %u,\n"
        "    \"n\": %u,\n"
        "    \"iv\": \"%s\",\n"
        "    \"ciphertext\": \"%s\",\n"
        "    \"tag\": \"%s\"\n"
        "  },\n"
        "  \"braid_chunk\": {\n"
        "    \"has_chunk\": %s,\n"
        "    \"epoch\": %u,\n"
        "    \"phase_type\": %u,\n"
        "    \"chunk_index\": %u,\n"
        "    \"total_chunks\": %u,\n"
        "    \"data\": \"%s\"\n"
        "  }",
        (int)env->type,
        env->sender_id,
        env->receiver_id,
        (unsigned long long)env->timestamp,
        b64_dhr,
        env->ratchet_msg.header.pn,
        env->ratchet_msg.header.n,
        b64_iv,
        b64_ct,
        b64_tag,
        env->ratchet_msg.braid_chunk.has_chunk ? "true" : "false",
        env->ratchet_msg.braid_chunk.epoch,
        env->ratchet_msg.braid_chunk.phase_type,
        env->ratchet_msg.braid_chunk.chunk_index,
        env->ratchet_msg.braid_chunk.total_chunks,
        b64_braid_data
    );

    if (env->type == MSG_TYPE_HANDSHAKE_INIT) {
        offset += snprintf(json + offset, alloc_sz - offset,
            ",\n  \"handshake_init\": {\n"
            "    \"ik_classical\": \"%s\",\n"
            "    \"ik_pq\": \"%s\",\n"
            "    \"ephemeral_pub\": \"%s\",\n"
            "    \"spk_id\": %u,\n"
            "    \"has_opk\": %s,\n"
            "    \"opk_id\": %u,\n"
            "    \"pq_ciphertext\": \"%s\",\n"
            "    \"signature\": \"%s\"\n"
            "  }\n}",
            b64_init_ik_classical,
            b64_init_ik_pq,
            b64_init_ek,
            env->init_msg.spk_id,
            env->init_msg.has_opk ? "true" : "false",
            env->init_msg.opk_id,
            b64_init_pqct,
            b64_init_sig
        );
    } else {
        offset += snprintf(json + offset, alloc_sz - offset, "\n}");
    }

    free(b64_dhr); free(b64_iv); free(b64_ct); free(b64_tag); free(b64_braid_data);
    if (b64_init_ik_classical) free(b64_init_ik_classical);
    if (b64_init_ik_pq) free(b64_init_ik_pq);
    if (b64_init_ek) free(b64_init_ek);
    if (b64_init_pqct) free(b64_init_pqct);
    if (b64_init_sig) free(b64_init_sig);

    return json;
}

int message_deserialize_envelope(const char *json_str, message_envelope_t *out_env) {
    if (!json_str || !out_env) return -1;
    memset(out_env, 0, sizeof(*out_env));

    uint32_t type_val = 0;
    if (json_get_uint32(json_str, "type", &type_val) != 0) return -1;
    out_env->type = (message_envelope_type_t)type_val;

    json_get_string(json_str, "sender_id", out_env->sender_id, sizeof(out_env->sender_id));
    json_get_string(json_str, "receiver_id", out_env->receiver_id, sizeof(out_env->receiver_id));
    json_get_uint64(json_str, "timestamp", &out_env->timestamp);

    /* Ratchet fields */
    char b64_dhr[128] = {0};
    char b64_iv[64] = {0};
    char b64_tag[64] = {0};
    json_get_string(json_str, "dhr", b64_dhr, sizeof(b64_dhr));
    json_get_string(json_str, "iv", b64_iv, sizeof(b64_iv));
    json_get_string(json_str, "tag", b64_tag, sizeof(b64_tag));

    json_get_uint32(json_str, "pn", &out_env->ratchet_msg.header.pn);
    json_get_uint32(json_str, "n", &out_env->ratchet_msg.header.n);

    size_t dlen = X25519_KEY_LEN;
    crypto_base64_decode(b64_dhr, out_env->ratchet_msg.header.dhr, &dlen);

    size_t iv_len = AES_GCM_IV_LEN;
    crypto_base64_decode(b64_iv, out_env->ratchet_msg.iv, &iv_len);

    size_t tag_len = AES_GCM_TAG_LEN;
    crypto_base64_decode(b64_tag, out_env->ratchet_msg.tag, &tag_len);

    /* Ciphertext */
    const char *ct_match = strstr(json_str, "\"ciphertext\"");
    if (ct_match) {
        ct_match = strchr(ct_match + 12, '\"');
        if (ct_match) {
            ct_match++;
            const char *ct_end = strchr(ct_match, '\"');
            if (ct_end) {
                size_t b64_ct_len = ct_end - ct_match;
                char *b64_ct_buf = (char *)malloc(b64_ct_len + 1);
                if (b64_ct_buf) {
                    memcpy(b64_ct_buf, ct_match, b64_ct_len);
                    b64_ct_buf[b64_ct_len] = '\0';

                    size_t raw_len = (b64_ct_len / 4) * 3 + 16;
                    uint8_t *raw_ct = (uint8_t *)malloc(raw_len);
                    if (raw_ct && crypto_base64_decode(b64_ct_buf, raw_ct, &raw_len) == 0) {
                        out_env->ratchet_msg.ciphertext = raw_ct;
                        out_env->ratchet_msg.ciphertext_len = raw_len;
                    } else {
                        if (raw_ct) free(raw_ct);
                    }
                    free(b64_ct_buf);
                }
            }
        }
    }

    /* Braid chunk */
    json_get_bool(json_str, "has_chunk", &out_env->ratchet_msg.braid_chunk.has_chunk);
    if (out_env->ratchet_msg.braid_chunk.has_chunk) {
        json_get_uint32(json_str, "epoch", &out_env->ratchet_msg.braid_chunk.epoch);
        uint32_t pt = 0, ci = 0, tc = 0;
        json_get_uint32(json_str, "phase_type", &pt);
        json_get_uint32(json_str, "chunk_index", &ci);
        json_get_uint32(json_str, "total_chunks", &tc);
        out_env->ratchet_msg.braid_chunk.phase_type = (uint8_t)pt;
        out_env->ratchet_msg.braid_chunk.chunk_index = (uint8_t)ci;
        out_env->ratchet_msg.braid_chunk.total_chunks = (uint8_t)tc;

        char b64_bdata[1024] = {0};
        json_get_string(json_str, "data", b64_bdata, sizeof(b64_bdata));
        size_t bsz = BRAID_CHUNK_SIZE;
        if (crypto_base64_decode(b64_bdata, out_env->ratchet_msg.braid_chunk.data, &bsz) == 0) {
            out_env->ratchet_msg.braid_chunk.chunk_len = (uint16_t)bsz;
        }
    }

    /* Handshake init if present */
    if (out_env->type == MSG_TYPE_HANDSHAKE_INIT) {
        char b64_ikc[128] = {0};
        char b64_ek[128] = {0};
        char *b64_ikpq = (char *)malloc(4096);
        char *b64_pqct = (char *)malloc(4096);
        char *b64_sig = (char *)malloc(8192);

        json_get_string(json_str, "ik_classical", b64_ikc, sizeof(b64_ikc));
        json_get_string(json_str, "ephemeral_pub", b64_ek, sizeof(b64_ek));
        if (b64_ikpq) json_get_string(json_str, "ik_pq", b64_ikpq, 4096);
        if (b64_pqct) json_get_string(json_str, "pq_ciphertext", b64_pqct, 4096);
        if (b64_sig) json_get_string(json_str, "signature", b64_sig, 8192);

        json_get_uint32(json_str, "spk_id", &out_env->init_msg.spk_id);
        json_get_bool(json_str, "has_opk", &out_env->init_msg.has_opk);
        json_get_uint32(json_str, "opk_id", &out_env->init_msg.opk_id);

        size_t ikc_len = X25519_KEY_LEN;
        crypto_base64_decode(b64_ikc, out_env->init_msg.initiator_identity.classical_pub, &ikc_len);

        size_t ek_len = X25519_KEY_LEN;
        crypto_base64_decode(b64_ek, out_env->init_msg.ephemeral_pub, &ek_len);

        if (b64_ikpq) {
            size_t ikpq_len = MLDSA65_PUBLICKEY_BYTES;
            crypto_base64_decode(b64_ikpq, out_env->init_msg.initiator_identity.pq_pub, &ikpq_len);
            free(b64_ikpq);
        }

        if (b64_pqct) {
            size_t pqct_len = MLKEM1024_CIPHERTEXT_BYTES;
            crypto_base64_decode(b64_pqct, out_env->init_msg.pq_ciphertext, &pqct_len);
            free(b64_pqct);
        }

        if (b64_sig) {
            size_t sig_len = MLDSA65_SIG_BYTES;
            crypto_base64_decode(b64_sig, out_env->init_msg.signature, &sig_len);
            out_env->init_msg.signature_len = sig_len;
            free(b64_sig);
        }
    }

    return 0;
}

void message_free_envelope(message_envelope_t *env) {
    if (env) {
        triple_ratchet_free_message(&env->ratchet_msg);
    }
}

