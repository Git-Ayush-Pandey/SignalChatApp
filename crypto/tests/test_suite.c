#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "../include/crypto.h"
#include "../include/identity.h"
#include "../include/prekey.h"
#include "../include/pqxdh.h"
#include "../include/double_ratchet.h"
#include "../include/mlkem_braid.h"
#include "../include/triple_ratchet.h"
#include "../include/session.h"
#include "../include/message.h"

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        printf("[-] FAILED: %s (line %d)\n", msg, __LINE__); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define TEST_PASS(msg) do { \
    printf("[+] PASSED: %s\n", msg); \
    g_tests_passed++; \
} while (0)

/* 1. Test X25519 & AES-GCM & HKDF Primitives */
void test_primitives(void) {
    printf("\n=== Running Cryptographic Primitives Tests ===\n");

    /* X25519 */
    uint8_t pk1[32], sk1[32], pk2[32], sk2[32];
    uint8_t ss1[32], ss2[32];
    TEST_ASSERT(crypto_x25519_keypair(pk1, sk1) == 0, "X25519 keypair 1");
    TEST_ASSERT(crypto_x25519_keypair(pk2, sk2) == 0, "X25519 keypair 2");
    TEST_ASSERT(crypto_x25519_scalarmult(ss1, sk1, pk2) == 0, "X25519 DH 1");
    TEST_ASSERT(crypto_x25519_scalarmult(ss2, sk2, pk1) == 0, "X25519 DH 2");
    TEST_ASSERT(memcmp(ss1, ss2, 32) == 0, "X25519 shared secret match");

    /* HKDF-SHA-512 */
    uint8_t okm1[64], okm2[64];
    uint8_t salt[32] = {1, 2, 3, 4};
    TEST_ASSERT(crypto_hkdf_sha512(salt, 32, ss1, 32, (const uint8_t*)"info", 4, okm1, 64) == 0, "HKDF 1");
    TEST_ASSERT(crypto_hkdf_sha512(salt, 32, ss2, 32, (const uint8_t*)"info", 4, okm2, 64) == 0, "HKDF 2");
    TEST_ASSERT(memcmp(okm1, okm2, 64) == 0, "HKDF output deterministic match");

    /* AES-256-GCM */
    const char *msg = "Quantum-Secure Signal Protocol End-to-End Test";
    size_t mlen = strlen(msg);
    uint8_t iv[12] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C};
    uint8_t aad[8] = "HEADER12";
    uint8_t ct[64];
    uint8_t tag[16];
    uint8_t pt[64];

    TEST_ASSERT(crypto_aes_256_gcm_encrypt(okm1, iv, 12, aad, 8, (const uint8_t*)msg, mlen, ct, tag, 16) == 0, "AES-GCM encrypt");
    TEST_ASSERT(crypto_aes_256_gcm_decrypt(okm1, iv, 12, aad, 8, ct, mlen, tag, 16, pt) == 0, "AES-GCM decrypt");
    pt[mlen] = '\0';
    TEST_ASSERT(strcmp((char*)pt, msg) == 0, "Decrypted plaintext matches original");

    /* Tamper detection */
    ct[0] ^= 0x55;
    TEST_ASSERT(crypto_aes_256_gcm_decrypt(okm1, iv, 12, aad, 8, ct, mlen, tag, 16, pt) != 0, "Tampered ciphertext rejected");

    TEST_PASS("Cryptographic Primitives (X25519, HKDF, AES-GCM)");
}

/* 2. Test ML-KEM-1024 and ML-DSA-65 */
void test_pqc_primitives(void) {
    printf("\n=== Running Post-Quantum Primitives Tests ===\n");

    /* ML-KEM-1024 */
    uint8_t kem_pk[MLKEM1024_PUBLICKEY_BYTES];
    uint8_t kem_sk[MLKEM1024_SECRETKEY_BYTES];
    uint8_t kem_ct[MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t ss_enc[MLKEM1024_SS_BYTES];
    uint8_t ss_dec[MLKEM1024_SS_BYTES];

    TEST_ASSERT(crypto_mlkem1024_keypair(kem_pk, kem_sk) == 0, "ML-KEM-1024 keypair");
    TEST_ASSERT(crypto_mlkem1024_encaps(kem_ct, ss_enc, kem_pk) == 0, "ML-KEM-1024 encapsulate");
    TEST_ASSERT(crypto_mlkem1024_decaps(ss_dec, kem_ct, kem_sk) == 0, "ML-KEM-1024 decapsulate");
    TEST_ASSERT(memcmp(ss_enc, ss_dec, MLKEM1024_SS_BYTES) == 0, "ML-KEM-1024 shared secret equality");

    /* Tampered ML-KEM ciphertext should produce mismatching secret (implicit rejection) */
    kem_ct[10] ^= 0xAA;
    uint8_t ss_bad[MLKEM1024_SS_BYTES];
    crypto_mlkem1024_decaps(ss_bad, kem_ct, kem_sk);
    TEST_ASSERT(memcmp(ss_enc, ss_bad, MLKEM1024_SS_BYTES) != 0, "Tampered ML-KEM ciphertext produces different secret");

    /* ML-DSA-65 */
    uint8_t dsa_pk[MLDSA65_PUBLICKEY_BYTES];
    uint8_t dsa_sk[MLDSA65_SECRETKEY_BYTES];
    uint8_t sig[MLDSA65_SIG_BYTES];
    size_t sig_len = 0;
    const char *auth_msg = "Authenticate Prekey Bundle With ML-DSA-65";

    TEST_ASSERT(crypto_mldsa65_keypair(dsa_pk, dsa_sk) == 0, "ML-DSA-65 keypair");
    TEST_ASSERT(crypto_mldsa65_sign(sig, &sig_len, (const uint8_t*)auth_msg, strlen(auth_msg), dsa_sk) == 0, "ML-DSA-65 sign");
    TEST_ASSERT(crypto_mldsa65_verify(sig, sig_len, (const uint8_t*)auth_msg, strlen(auth_msg), dsa_pk) == 0, "ML-DSA-65 verify");

    /* Invalid signature or message rejection */
    const char *tampered_msg = "Authenticate Prekey Bundle With ML-DSA-6X";
    TEST_ASSERT(crypto_mldsa65_verify(sig, sig_len, (const uint8_t*)tampered_msg, strlen(tampered_msg), dsa_pk) != 0, "ML-DSA-65 tampered message rejected");
    sig[20] ^= 0xFF;
    TEST_ASSERT(crypto_mldsa65_verify(sig, sig_len, (const uint8_t*)auth_msg, strlen(auth_msg), dsa_pk) != 0, "ML-DSA-65 corrupted signature rejected");

    TEST_PASS("Post-Quantum Primitives (ML-KEM-1024, ML-DSA-65)");
}

/* 3. Test Identity & Prekey Bundles */
void test_identity_and_prekeys(void) {
    printf("\n=== Running Identity & Prekey Tests ===\n");

    identity_keypair_t bob_id;
    TEST_ASSERT(identity_generate(&bob_id) == 0, "Generate Bob identity");

    identity_public_t bob_pub;
    TEST_ASSERT(identity_get_public(&bob_id, &bob_pub) == 0, "Get Bob public identity");

    uint8_t fp[64];
    TEST_ASSERT(identity_compute_fingerprint(&bob_pub, fp) == 0, "Compute fingerprint");

    prekey_store_t bob_store;
    TEST_ASSERT(prekey_store_init(&bob_store, &bob_id, 1, 10) == 0, "Init Bob prekey store");

    prekey_bundle_t bob_bundle;
    TEST_ASSERT(prekey_store_get_bundle(&bob_store, &bob_id, &bob_bundle) == 0, "Get Bob bundle");
    TEST_ASSERT(bob_bundle.has_opk == true, "Bundle contains OPK");
    TEST_ASSERT(prekey_bundle_verify(&bob_bundle) == 0, "Verify Bob prekey bundle ML-DSA signature");

    /* Tampering with signed prekey must fail verification */
    bob_bundle.spk_classical_pub[0] ^= 0x01;
    TEST_ASSERT(prekey_bundle_verify(&bob_bundle) != 0, "Tampered prekey bundle signature rejected");

    identity_wipe(&bob_id);
    prekey_store_wipe(&bob_store);
    TEST_PASS("Identity, Fingerprints and Prekey Bundle Verification");
}

/* 4. Test PQXDH Initial Handshake */
void test_pqxdh_handshake(void) {
    printf("\n=== Running PQXDH Handshake Tests ===\n");

    identity_keypair_t alice_id, bob_id;
    prekey_store_t bob_store;
    prekey_bundle_t bob_bundle;

    TEST_ASSERT(identity_generate(&alice_id) == 0, "Alice identity generate");
    TEST_ASSERT(identity_generate(&bob_id) == 0, "Bob identity generate");
    TEST_ASSERT(prekey_store_init(&bob_store, &bob_id, 42, 5) == 0, "Bob prekeys init");
    TEST_ASSERT(prekey_store_get_bundle(&bob_store, &bob_id, &bob_bundle) == 0, "Bob bundle export");

    uint8_t alice_sk[32];
    pqxdh_init_message_t init_msg;

    /* Alice executes PQXDH initiator */
    TEST_ASSERT(pqxdh_initiator_handshake(&alice_id, &bob_bundle, alice_sk, &init_msg) == 0, "Alice PQXDH handshake");

    /* Bob executes PQXDH receiver */
    uint8_t bob_sk[32];
    TEST_ASSERT(pqxdh_receiver_handshake(&bob_id, &bob_store, &init_msg, bob_sk) == 0, "Bob PQXDH handshake");

    /* Both derived identical master shared secret */
    TEST_ASSERT(memcmp(alice_sk, bob_sk, 32) == 0, "Alice and Bob master SK match");

    /* Replay or reused OPK test: Bob attempting to reuse same consumed OPK */
    uint8_t bob_sk2[32];
    TEST_ASSERT(pqxdh_receiver_handshake(&bob_id, &bob_store, &init_msg, bob_sk2) != 0, "Replayed OPK correctly rejected");

    identity_wipe(&alice_id);
    identity_wipe(&bob_id);
    prekey_store_wipe(&bob_store);
    TEST_PASS("PQXDH Initial Key Agreement (Hybrid X25519 + ML-KEM-1024 + ML-DSA-65 Auth)");
}

/* 5. Test Double Ratchet & Out-of-Order Delivery */
void test_double_ratchet(void) {
    printf("\n=== Running Double Ratchet Tests ===\n");

    uint8_t master_sk[32];
    crypto_random_bytes(master_sk, 32);

    uint8_t bob_dh_pk[32], bob_dh_sk[32];
    crypto_x25519_keypair(bob_dh_pk, bob_dh_sk);

    double_ratchet_state_t alice, bob;
    TEST_ASSERT(double_ratchet_init_sender(&alice, master_sk, bob_dh_pk) == 0, "Init Alice sender DR");
    TEST_ASSERT(double_ratchet_init_receiver(&bob, master_sk, bob_dh_sk, bob_dh_pk) == 0, "Init Bob receiver DR");

    /* Alice sends 3 messages */
    ratchet_header_t h[3];
    uint8_t iv[3][12], ct[3][64], tag[3][16];
    const char *msgs[3] = {"Message 1: Hello Bob", "Message 2: How are you?", "Message 3: Out-of-order test"};

    for (int i = 0; i < 3; i++) {
        TEST_ASSERT(double_ratchet_encrypt(&alice, (const uint8_t*)msgs[i], strlen(msgs[i]),
                                           &h[i], iv[i], ct[i], tag[i]) == 0, "Alice encrypt");
    }

    /* Bob receives msg 2 FIRST (out of order), skipping msg 0 and 1 */
    uint8_t pt[64];
    TEST_ASSERT(double_ratchet_decrypt(&bob, &h[2], iv[2], ct[2], strlen(msgs[2]), tag[2], pt) == 0, "Bob decrypt msg 2");
    pt[strlen(msgs[2])] = '\0';
    TEST_ASSERT(strcmp((char*)pt, msgs[2]) == 0, "Msg 2 decrypted correctly");

    /* Bob now receives msg 0 (from skipped keys table) */
    TEST_ASSERT(double_ratchet_decrypt(&bob, &h[0], iv[0], ct[0], strlen(msgs[0]), tag[0], pt) == 0, "Bob decrypt msg 0 from skipped keys");
    pt[strlen(msgs[0])] = '\0';
    TEST_ASSERT(strcmp((char*)pt, msgs[0]) == 0, "Msg 0 decrypted correctly");

    /* Bob now receives msg 1 (from skipped keys table) */
    TEST_ASSERT(double_ratchet_decrypt(&bob, &h[1], iv[1], ct[1], strlen(msgs[1]), tag[1], pt) == 0, "Bob decrypt msg 1 from skipped keys");
    pt[strlen(msgs[1])] = '\0';
    TEST_ASSERT(strcmp((char*)pt, msgs[1]) == 0, "Msg 1 decrypted correctly");

    /* Replay attack test: Bob receiving msg 1 a second time */
    TEST_ASSERT(double_ratchet_decrypt(&bob, &h[1], iv[1], ct[1], strlen(msgs[1]), tag[1], pt) != 0, "Replayed message rejected");

    /* Bob replies to Alice (DH ratchet turns) */
    ratchet_header_t h_reply;
    uint8_t iv_reply[12], ct_reply[64], tag_reply[16];
    const char *reply = "Bob reply: Out-of-order delivery worked!";
    TEST_ASSERT(double_ratchet_encrypt(&bob, (const uint8_t*)reply, strlen(reply),
                                       &h_reply, iv_reply, ct_reply, tag_reply) == 0, "Bob reply encrypt");

    TEST_ASSERT(double_ratchet_decrypt(&alice, &h_reply, iv_reply, ct_reply, strlen(reply), tag_reply, pt) == 0, "Alice decrypt reply");
    pt[strlen(reply)] = '\0';
    TEST_ASSERT(strcmp((char*)pt, reply) == 0, "Alice got Bob reply");

    double_ratchet_wipe(&alice);
    double_ratchet_wipe(&bob);
    TEST_PASS("Double Ratchet (DH steps, chain keys, skipped keys, out-of-order handling, replay defense)");
}

/* 6. Test ML-KEM Braid (Sparse Continuous Key Agreement) & Triple Ratchet */
void test_mlkem_braid_and_triple_ratchet(void) {
    printf("\n=== Running ML-KEM Braid & Triple Ratchet Tests ===\n");

    uint8_t master_sk[32];
    crypto_random_bytes(master_sk, 32);

    uint8_t bob_dh_pk[32], bob_dh_sk[32];
    crypto_x25519_keypair(bob_dh_pk, bob_dh_sk);

    triple_ratchet_state_t alice_tr, bob_tr;
    TEST_ASSERT(triple_ratchet_init_sender(&alice_tr, master_sk, bob_dh_pk) == 0, "Alice TR init sender");
    TEST_ASSERT(triple_ratchet_init_receiver(&bob_tr, master_sk, bob_dh_sk, bob_dh_pk) == 0, "Bob TR init receiver");

    /* Simulate a back-and-forth chat across messages to complete a full ML-KEM Braid epoch!
       Epoch 1:
       Alice sends 4 messages carrying 4 chunks of ML-KEM-1024 public key (BRAID_TOTAL_CHUNKS = 4).
       Bob reassembles, encapsulates fresh post-quantum secret, and sends 4 replies carrying 4 ciphertext chunks.
       Alice reassembles, decapsulates, and both have ratcheted root key with ML-KEM!
    */
    char send_buf[128];
    uint8_t recv_buf[128];
    size_t recv_len = 0;

    for (int i = 0; i < 4; i++) {
        snprintf(send_buf, sizeof(send_buf), "Alice msg %d (Braid EK chunk %d)", i + 1, i + 1);
        triple_ratchet_message_t msg;
        TEST_ASSERT(triple_ratchet_encrypt(&alice_tr, (const uint8_t*)send_buf, strlen(send_buf), &msg) == 0, "Alice TR encrypt");
        TEST_ASSERT(msg.braid_chunk.has_chunk == true, "Alice message carries Braid chunk");
        TEST_ASSERT(msg.braid_chunk.phase_type == 1, "Alice sends EK chunk");

        TEST_ASSERT(triple_ratchet_decrypt(&bob_tr, &msg, recv_buf, &recv_len) == 0, "Bob TR decrypt");
        recv_buf[recv_len] = '\0';
        TEST_ASSERT(strcmp((char*)recv_buf, send_buf) == 0, "Bob decrypted Alice msg");
        triple_ratchet_free_message(&msg);
    }

    /* Bob has now received all 4 EK chunks and encapsulated post-quantum secret!
       Now Bob replies with 4 messages carrying the 4 CT chunks back to Alice. */
    for (int i = 0; i < 4; i++) {
        snprintf(send_buf, sizeof(send_buf), "Bob reply %d (Braid CT chunk %d)", i + 1, i + 1);
        triple_ratchet_message_t msg;
        TEST_ASSERT(triple_ratchet_encrypt(&bob_tr, (const uint8_t*)send_buf, strlen(send_buf), &msg) == 0, "Bob TR encrypt");
        TEST_ASSERT(msg.braid_chunk.has_chunk == true, "Bob reply carries Braid CT chunk");
        TEST_ASSERT(msg.braid_chunk.phase_type == 2, "Bob sends CT chunk");

        TEST_ASSERT(triple_ratchet_decrypt(&alice_tr, &msg, recv_buf, &recv_len) == 0, "Alice TR decrypt");
        recv_buf[recv_len] = '\0';
        TEST_ASSERT(strcmp((char*)recv_buf, send_buf) == 0, "Alice decrypted Bob reply");
        triple_ratchet_free_message(&msg);
    }

    /* Both Alice and Bob have completed Braid epoch 1 and their root keys have post-quantum ratcheted! */
    TEST_ASSERT(alice_tr.active_pq_epoch >= 1, "Alice active PQ epoch updated");
    TEST_ASSERT(bob_tr.active_pq_epoch >= 1, "Bob active PQ epoch updated");

    /* Alice sends a follow-up message to Bob encrypted under the post-quantum ratcheted root state */
    const char *follow_up = "Alice to Bob: Post-Quantum Ratcheted message!";
    triple_ratchet_message_t post_pq_msg;
    TEST_ASSERT(triple_ratchet_encrypt(&alice_tr, (const uint8_t*)follow_up, strlen(follow_up), &post_pq_msg) == 0, "Alice post-PQ encrypt");
    TEST_ASSERT(triple_ratchet_decrypt(&bob_tr, &post_pq_msg, recv_buf, &recv_len) == 0, "Bob post-PQ decrypt");
    recv_buf[recv_len] = '\0';
    TEST_ASSERT(strcmp((char*)recv_buf, follow_up) == 0, "Bob decrypted post-PQ ratcheted message");
    triple_ratchet_free_message(&post_pq_msg);

    triple_ratchet_wipe(&alice_tr);
    triple_ratchet_wipe(&bob_tr);
    TEST_PASS("ML-KEM Braid SCKA Chunking & Triple Ratchet Root Ratcheting");
}

/* 7. Test Message Envelope Serialization & Deserialization */
void test_message_envelopes(void) {
    printf("\n=== Running Message Envelope Serialization Tests ===\n");

    message_envelope_t env;
    memset(&env, 0, sizeof(env));
    env.type = MSG_TYPE_RATCHET_MESSAGE;
    strcpy(env.sender_id, "alice-123");
    strcpy(env.receiver_id, "bob-456");
    env.timestamp = 1710000000;
    crypto_random_bytes(env.ratchet_msg.header.dhr, 32);
    env.ratchet_msg.header.pn = 5;
    env.ratchet_msg.header.n = 12;
    crypto_random_bytes(env.ratchet_msg.iv, 12);
    crypto_random_bytes(env.ratchet_msg.tag, 16);

    const char *dummy_ct = "ENCRYPTED_CIPHERTEXT_BYTES_HERE";
    env.ratchet_msg.ciphertext_len = strlen(dummy_ct);
    env.ratchet_msg.ciphertext = (uint8_t*)strdup(dummy_ct);

    env.ratchet_msg.braid_chunk.has_chunk = true;
    env.ratchet_msg.braid_chunk.epoch = 2;
    env.ratchet_msg.braid_chunk.phase_type = 1;
    env.ratchet_msg.braid_chunk.chunk_index = 0;
    env.ratchet_msg.braid_chunk.total_chunks = 4;
    env.ratchet_msg.braid_chunk.chunk_len = 10;
    memset(env.ratchet_msg.braid_chunk.data, 0x42, 10);

    char *json = message_serialize_envelope(&env);
    TEST_ASSERT(json != NULL, "Serialize envelope");

    message_envelope_t decoded;
    TEST_ASSERT(message_deserialize_envelope(json, &decoded) == 0, "Deserialize envelope");

    TEST_ASSERT(decoded.type == MSG_TYPE_RATCHET_MESSAGE, "Decoded type match");
    TEST_ASSERT(strcmp(decoded.sender_id, "alice-123") == 0, "Decoded sender_id match");
    TEST_ASSERT(strcmp(decoded.receiver_id, "bob-456") == 0, "Decoded receiver_id match");
    TEST_ASSERT(decoded.ratchet_msg.header.pn == 5, "Decoded pn match");
    TEST_ASSERT(decoded.ratchet_msg.header.n == 12, "Decoded n match");
    TEST_ASSERT(memcmp(decoded.ratchet_msg.header.dhr, env.ratchet_msg.header.dhr, 32) == 0, "Decoded dhr match");
    TEST_ASSERT(memcmp(decoded.ratchet_msg.ciphertext, dummy_ct, strlen(dummy_ct)) == 0, "Decoded ciphertext match");
    TEST_ASSERT(decoded.ratchet_msg.braid_chunk.has_chunk == true, "Decoded braid chunk present");
    TEST_ASSERT(decoded.ratchet_msg.braid_chunk.epoch == 2, "Decoded braid chunk epoch match");

    free(json);
    message_free_envelope(&env);
    message_free_envelope(&decoded);
    TEST_PASS("Message JSON Envelope Serialization & Deserialization");
}

/* 8. Test Client Vault Encrypted Persistence */
void test_vault_persistence(void) {
    printf("\n=== Running Client Vault Persistence Tests ===\n");

    client_vault_t *alice_vault = (client_vault_t *)malloc(sizeof(client_vault_t));
    TEST_ASSERT(alice_vault != NULL, "Alloc alice vault");
    TEST_ASSERT(vault_init(alice_vault) == 0, "Vault init");

    const char *vault_file = "test_alice_vault.dat";
    const char *password = "SuperSecretPassword123!";

    /* Save encrypted vault */
    TEST_ASSERT(vault_save_to_file(alice_vault, vault_file, password) == 0, "Vault save to file");

    /* Load into fresh vault */
    client_vault_t *restored_vault = (client_vault_t *)malloc(sizeof(client_vault_t));
    TEST_ASSERT(restored_vault != NULL, "Alloc restored vault");
    TEST_ASSERT(vault_load_from_file(restored_vault, vault_file, password) == 0, "Vault load from file");

    /* Verify keys match */
    TEST_ASSERT(memcmp(alice_vault->my_identity.classical_pub,
                       restored_vault->my_identity.classical_pub, 32) == 0, "Classical identity matches after restore");
    TEST_ASSERT(memcmp(alice_vault->my_identity.pq_pub,
                       restored_vault->my_identity.pq_pub, MLDSA65_PUBLICKEY_BYTES) == 0, "Post-quantum identity matches after restore");

    /* Wrong password test */
    client_vault_t *bad_vault = (client_vault_t *)malloc(sizeof(client_vault_t));
    TEST_ASSERT(bad_vault != NULL, "Alloc bad vault");
    memset(bad_vault, 0, sizeof(*bad_vault));
    TEST_ASSERT(vault_load_from_file(bad_vault, vault_file, "WrongPassword!") != 0, "Wrong password fails to unlock vault");

    remove(vault_file);
    vault_wipe(alice_vault);
    vault_wipe(restored_vault);
    free(alice_vault);
    free(restored_vault);
    free(bad_vault);
    TEST_PASS("Client Encrypted Vault File Persistence and Session Restoration");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    printf("=======================================================\n");
    printf("   C CRYPTOGRAPHIC ENGINE TEST SUITE FOR SIGNAL E2EE   \n");
    printf("   Algorithms: X25519, ML-KEM-1024, ML-DSA-65,         \n");
    printf("               AES-256-GCM, HKDF-SHA-512, Braid, TR   \n");
    printf("=======================================================\n");

    test_primitives();
    test_pqc_primitives();
    test_identity_and_prekeys();
    test_pqxdh_handshake();
    test_double_ratchet();
    test_mlkem_braid_and_triple_ratchet();
    test_message_envelopes();
    test_vault_persistence();

    printf("\n=======================================================\n");
    printf("TEST SUMMARY: %d passed, %d failed\n", g_tests_passed, g_tests_failed);
    printf("=======================================================\n");

    return (g_tests_failed == 0) ? 0 : 1;
}
