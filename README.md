# Quantum-Secure Signal Protocol End-to-End Encrypted Chat Application

A complete, production-grade one-to-one messaging application implementing the **Signal Protocol** with **Post-Quantum Cryptography (PQC)** from the ground up in **C (C11)**.

> **Zero Built-in Signal Libraries:** This application does **NOT** use `@signalapp/libsignal-client`, `libsignal`, `signal-protocol-javascript`, `signal-cli`, or any official Signal SDK. The protocol state machine, PQXDH key exchange, Double Ratchet, Triple Ratchet, ML-KEM Braid, session vault, and message serialization were implemented by us in C.

---

## 1. Cryptographic Architecture

```
+---------------------------------------------------------------------------------------+
|                                    ALICE'S DEVICE                                     |
|                                                                                       |
|   +-----------------------+                    +----------------------------------+   |
|   |   React + TS Client   |  HTTP / 127.0.0.1  |  C Cryptographic Engine Daemon   |   |
|   |      (Port 5173)      | <----------------> |           (Port 5005)            |   |
|   +-----------------------+     (Port 5005)    +----------------------------------+   |
|               |                                                  |                    |
|               | (Relays Ciphertext Envelopes Only)               |                    |
+---------------|--------------------------------------------------|--------------------+
                |                                                  |
                | WebSocket / REST                                 | (Local E2EE boundary)
                v                                                  v
+---------------------------------------------------------------------------------------+
|                             UNTRUSTED RELAY SERVER (Node.js)                          |
|                                       (Port 3001)                                     |
|                                                                                       |
|  * Stores Encrypted Message Envelopes (Zero Plaintext)                                |
|  * Manages Public Prekey Bundles & Atomic One-Time Prekey (OPK) Allocation            |
|  * Real-time WebSocket Presence & Relay                                               |
+---------------------------------------------------------------------------------------+
                |
                | (Relays Ciphertext Envelopes Only)
                v
+---------------------------------------------------------------------------------------+
|                                     BOB'S DEVICE                                      |
|                                                                                       |
|   +-----------------------+                    +----------------------------------+   |
|   |   React + TS Client   |  HTTP / 127.0.0.1  |  C Cryptographic Engine Daemon   |   |
|   |      (Port 5173)      | <----------------> |           (Port 5005)            |   |
|   +-----------------------+     (Port 5005)    +----------------------------------+   |
+---------------------------------------------------------------------------------------+
```

### Protocol Specifications

1. **PQXDH (Post-Quantum Extended Triple Diffie-Hellman):**
   - **Classical DH:** X25519 (Curve25519).
   - **Post-Quantum KEM:** NIST FIPS 203 **ML-KEM-1024** (Kyber-1024).
   - **Key Derivation:** HKDF-SHA-512 transcript binding:
     $$\text{KM} = 0\text{xFF}^{32} \parallel \text{DH}_1 \parallel \text{DH}_2 \parallel \text{DH}_3 \,[\parallel \text{DH}_4] \parallel \text{SS}_{\text{PQ}}$$
   - **One-Time Prekeys (OPK):** Atomically consumed from relay server.

2. **Quantum-Resistant Identity Authentication Layer (Extension to Signal PQXDH):**
   - **Signatures:** NIST FIPS 204 **ML-DSA-65** (Dilithium3).
   - Authenticates Identity Public Keys, Signed Prekeys (SPK), and Initial Handshake Transcripts.

3. **Double Ratchet:**
   - Symmetric KDF chains (Sending & Receiving chains) using HMAC-SHA-256.
   - Asymmetric Diffie-Hellman ratcheting steps using ephemeral X25519 pairs.
   - Skipped message key store for out-of-order message delivery & replay protection.

4. **Triple Ratchet & ML-KEM Braid SCKA:**
   - ML-KEM-1024 encapsulation keys (1568 bytes) are chunked into 4 slices of 392 bytes and streamed across consecutive messages.
   - Upon reassembly, an ephemeral post-quantum shared secret is derived and ratcheted into new post-quantum epochs.

5. **AEAD Cipher:**
   - **AES-256-GCM** with 96-bit IV and 128-bit authentication tag.

---

## 2. Directory Structure

```
Signal-chat-app/
├── crypto/                  # C Cryptographic Engine Core
│   ├── include/             # Public API headers (C11)
│   │   ├── crypto.h         # Low-level primitives (AES-GCM, HKDF, X25519, ML-KEM, ML-DSA)
│   │   ├── identity.h       # Hybrid identity (X25519 + ML-DSA-65) & Safety Numbers
│   │   ├── prekey.h         # Signed Prekeys & OPK pool management
│   │   ├── pqxdh.h          # Hybrid PQXDH handshake
│   │   ├── double_ratchet.h # Classical Double Ratchet state machine
│   │   ├── mlkem_braid.h    # ML-KEM Braid chunking & SCKA state machine
│   │   ├── triple_ratchet.h # Triple Ratchet orchestrator
│   │   ├── session.h        # Session storage & encrypted vault persistence
│   │   └── message.h        # JSON envelope serialization & deserialization
│   ├── src/                 # Protocol implementation sources
│   ├── pqc/                 # Standard vetted PQC implementations (from PQClean)
│   │   ├── mlkem1024/       # ML-KEM-1024 C implementation (NIST FIPS 203)
│   │   ├── mldsa65/         # ML-DSA-65 C implementation (NIST FIPS 204)
│   │   └── common/          # Keccak/FIPS-202 & secure randombytes
│   ├── daemon/              # Local HTTP daemon (Winsock HTTP API on port 5005)
│   │   └── client_daemon.c
│   ├── tests/               # Comprehensive unit and integration test suite
│   │   └── test_suite.c
│   └── bin/                 # Compiled binaries & OpenSSL DLL
├── server/                  # Zero-Knowledge Untrusted Relay Server
│   ├── src/
│   │   ├── server.ts        # Express REST API (Auth, prekey bundles, message relay)
│   │   ├── ws.ts            # Real-time WebSocket relay server & presence
│   │   └── db.ts            # SQLite database schema (better-sqlite3)
│   └── package.json
├── client/                  # React + TypeScript Web Application
│   ├── src/
│   │   ├── components/      # Navbar, Sidebar, ChatArea, AuthModal, SecurityDrawer
│   │   ├── services/        # api.ts, cryptoEngine.ts, websocket.ts
│   │   ├── types/           # TypeScript data interfaces
│   │   └── App.tsx          # Main messaging application
│   ├── vite.config.ts       # Vite bundler & reverse proxy configuration
│   └── package.json
├── start-daemon.bat         # Launch script for C Crypto Daemon
├── start-server.bat         # Launch script for Relay Server
└── start-client.bat         # Launch script for React Frontend
```

---

## 3. How to Run the Application

### Prerequisites

- **GCC Compiler:** MinGW-w64 with OpenSSL 3.x libraries (`-lcrypto -lws2_32 -lbcrypt`).
- **Node.js:** v18+ and `npm`.

### Quick Start (3 Terminals or Batch Scripts)

#### Terminal 1: C Cryptographic Daemon
```bat
start-daemon.bat
```
*(Runs on `http://127.0.0.1:5005`)*

#### Terminal 2: Untrusted Relay Server
```bat
start-server.bat
```
*(Runs on `http://localhost:3001` and `ws://localhost:3001/ws`)*

#### Terminal 3: React Web Client
```bat
start-client.bat
```
*(Runs on `http://localhost:5173`)*

Open your browser at `http://localhost:5173` to register users and begin quantum-secure chat!

---

## 4. Running the C Cryptographic Engine Test Suite

The C test suite tests all 8 core layers:

```powershell
cd crypto\tests
.\test_suite.exe
```

Expected output:
```
=======================================================
   C CRYPTOGRAPHIC ENGINE TEST SUITE FOR SIGNAL E2EE   
   Algorithms: X25519, ML-KEM-1024, ML-DSA-65,         
               AES-256-GCM, HKDF-SHA-512, Braid, TR   
=======================================================

=== Running Cryptographic Primitives Tests ===
[+] PASSED: Cryptographic Primitives (X25519, HKDF, AES-GCM)

=== Running Post-Quantum Primitives Tests ===
[+] PASSED: Post-Quantum Primitives (ML-KEM-1024, ML-DSA-65)

=== Running Identity & Prekey Tests ===
[+] PASSED: Identity, Fingerprints and Prekey Bundle Verification

=== Running PQXDH Handshake Tests ===
[+] PASSED: PQXDH Initial Key Agreement (Hybrid X25519 + ML-KEM-1024 + ML-DSA-65 Auth)

=== Running Double Ratchet Tests ===
[+] PASSED: Double Ratchet (DH steps, chain keys, skipped keys, out-of-order handling, replay defense)

=== Running ML-KEM Braid & Triple Ratchet Tests ===
[+] PASSED: ML-KEM Braid SCKA Chunking & Triple Ratchet Root Ratcheting

=== Running Message Envelope Serialization Tests ===
[+] PASSED: Message JSON Envelope Serialization & Deserialization

=== Running Client Vault Persistence Tests ===
[+] PASSED: Client Encrypted Vault File Persistence and Session Restoration

=======================================================
TEST SUMMARY: 8 passed, 0 failed
=======================================================
```

---

## 5. Security & Privacy Guarantees

1. **Zero-Knowledge Untrusted Relay:** The backend never receives plaintext or user private keys. All payload encryption/decryption happens strictly inside the local C engine daemon.
2. **Forward Secrecy & Break-in Recovery:** Guaranteed on a per-message basis via the Double Ratchet.
3. **Post-Quantum Security:** Continuous forward secrecy against quantum adversaries via ML-KEM-1024 Braid ratcheting.
4. **Identity Verification:** 60-digit Safety Numbers derived symmetrically via SHA-512 over hybrid public identity keys.

