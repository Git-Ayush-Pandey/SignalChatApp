# Quantum-Secure Signal Protocol End-to-End Encrypted Chat Application

A full-stack one-to-one end-to-end encrypted messaging application implementing the **Signal Protocol** with **Post-Quantum Cryptography (PQC)** from the ground up in **C (C11)**, paired with a zero-knowledge **Node.js + MongoDB Atlas** relay server and a **React + TypeScript** WhatsApp-style chat interface.

> **Zero Built-in Signal Libraries:** This application does **not** use `@signalapp/libsignal-client`, `libsignal`, `signal-protocol-javascript`, `signal-cli`, or any official Signal SDK. The protocol state machine, PQXDH key exchange, Double Ratchet, Triple Ratchet, ML-KEM Braid, encrypted session vault, and message envelope serialization are implemented from scratch in C.

---

## 1. Architecture Overview

```
+---------------------------------------------------------------------------------------+
|                                    ALICE'S DEVICE                                     |
|                                                                                       |
|   +-----------------------+                    +----------------------------------+   |
|   |   React + TS Client   |  HTTP / 127.0.0.1  |  C Cryptographic Engine Daemon   |   |
|   |      (Port 5173)      | <----------------> |           (Port 5005)            |   |
|   |  + IndexedDB Cache    |                    |  + AES-256-GCM Encrypted Vaults  |   |
|   +-----------------------+                    +----------------------------------+   |
|               |                                                  |                    |
|               | REST + WebSocket (Ciphertext Envelopes Only)     | (Local E2EE boundary)|
+---------------|--------------------------------------------------|--------------------+
                |                                                  |
                v                                                  v
+---------------------------------------------------------------------------------------+
|                   UNTRUSTED RELAY SERVER (Node.js + Express + ws)                     |
|                                       (Port 3001)                                     |
|                                                                                       |
|  * Zero Plaintext: Stores & relays authenticated ciphertext envelopes only            |
|  * MongoDB Cloud Atlas persistence (users, public bundles, OPKs, encrypted messages)  |
|  * Atomic One-Time Prekey (OPK) allocation & real-time WebSocket presence             |
+---------------------------------------------------------------------------------------+
                |
                | REST + WebSocket (Ciphertext Envelopes Only)
                v
+---------------------------------------------------------------------------------------+
|                                     BOB'S DEVICE                                      |
|                                                                                       |
|   +-----------------------+                    +----------------------------------+   |
|   |   React + TS Client   |  HTTP / 127.0.0.1  |  C Cryptographic Engine Daemon   |   |
|   |      (Port 5173)      | <----------------> |           (Port 5005)            |   |
|   |  + IndexedDB Cache    |                    |  + AES-256-GCM Encrypted Vaults  |   |
|   +-----------------------+                    +----------------------------------+   |
+---------------------------------------------------------------------------------------+
```

### Cryptographic & Protocol Specifications

1. **PQXDH (Post-Quantum Extended Triple Diffie-Hellman):**
   - **Classical DH:** X25519 (Curve25519).
   - **Post-Quantum KEM:** NIST FIPS 203 **ML-KEM-1024**.
   - **Key Derivation:** HKDF-SHA-512 transcript binding (`0xFF^32 || DH1 || DH2 || DH3 [|| DH4] || SS_PQ`).
   - **One-Time Prekeys (OPK):** Atomically allocated via MongoDB `findOneAndUpdate`.

2. **Quantum-Resistant Identity Authentication:**
   - **Signatures:** NIST FIPS 204 **ML-DSA-65**.
   - Signs Identity Public Keys, Signed Prekeys (SPK), and initial handshake transcripts.

3. **Double Ratchet:**
   - Symmetric KDF chains (Sending & Receiving chains) using HMAC-SHA-256.
   - Asymmetric Diffie-Hellman ratcheting steps using ephemeral X25519 pairs.
   - Skipped message key store for out-of-order delivery and replay protection.

4. **Triple Ratchet & ML-KEM Braid:**
   - ML-KEM-1024 encapsulation keys (1568 bytes) are chunked into 4 slices of 392 bytes and streamed across consecutive messages.
   - Upon reassembly, an ephemeral post-quantum shared secret is ratcheted into new post-quantum epochs.

5. **AEAD Cipher & Storage Security:**
   - **Message Encryption:** **AES-256-GCM** with 96-bit IV and 128-bit authentication tag.
   - **Local Vault Persistence:** Per-user binary vaults (`crypto/bin/vaults/<username>.vault`) encrypted with AES-256-GCM using an HKDF-SHA-512 key derived from the user's password.
   - **Client History Cache:** Browser **IndexedDB** (`signal_e2ee_<userId>`) stores decrypted messages locally so ratchet keys are never reused on refresh.

---

## 2. Directory Structure

```
Signal-chat-app/
├── crypto/                      # C11 Cryptographic Engine Core
│   ├── include/                 # Headers (crypto, identity, prekey, pqxdh, ratchets, session, message)
│   ├── src/                     # Protocol state machine & vault persistence implementations
│   ├── pqc/                     # Vetted PQClean C implementations (mlkem1024, mldsa65, common)
│   ├── daemon/                  # Local HTTP daemon (Winsock API on port 5005)
│   │   └── client_daemon.c
│   ├── tests/                   # C unit & protocol test suite (test_suite.c)
│   └── bin/                     # Compiled Windows daemon binary & OpenSSL 3.x DLL
├── server/                      # Zero-Knowledge Untrusted Relay Server (TypeScript)
│   ├── src/
│   │   ├── env.ts               # Lightweight .env loader (platform env vars take precedence)
│   │   ├── db.ts                # MongoDB Atlas connection, indexes, atomic OPK allocation
│   │   ├── ws.ts                # Real-time WebSocket relay server & presence
│   │   └── server.ts            # Express REST API (Auth, keys, conversations, message relay)
│   ├── .env.example             # Server environment variable template
│   ├── tsconfig.json
│   └── package.json
├── client/                      # React + TypeScript + Tailwind Web Client
│   ├── src/
│   │   ├── components/          # Navbar, Sidebar, ChatArea, AuthModal, VaultUnlockModal, SecurityDrawer
│   │   ├── services/            # api.ts, cryptoEngine.ts, localStore.ts (IndexedDB), websocket.ts
│   │   ├── types/               # TypeScript interfaces
│   │   └── App.tsx              # Two-panel WhatsApp-style encrypted chat UI
│   ├── .env.example             # Frontend environment variable template
│   ├── vite.config.ts
│   └── package.json
├── tests/                       # End-to-end integration test suites (PowerShell)
│   ├── test_persistence_lifecycle.ps1
│   └── test_conversation_dashboard.ps1
├── render.yaml                  # Render Blueprint for relay Web Service + frontend Static Site
├── start-daemon.bat             # Launch script for C Crypto Daemon
├── start-server.bat             # Launch script for Relay Server
└── start-client.bat             # Launch script for React Frontend
```

---

## 3. Local Setup & Running the Application

### Prerequisites
- **Node.js:** v20+ (tested on v22) and `npm`.
- **MongoDB Atlas** (or MongoDB connection URI).
- **GCC Compiler (optional, only if recompiling C code):** MinGW-w64 with OpenSSL 3.x (`-lcrypto -ladvapi32 -lbcrypt -lws2_32`). Prebuilt `crypto/bin/client_daemon.exe` is included for Windows.

### 1. Install Dependencies & Configure Environment Files

```powershell
# Server setup
cd server
npm install
copy .env.example .env
# Edit server/.env and set MONGODB_URI, MONGODB_DB_NAME, JWT_SECRET, CORS_ORIGIN
npm run build

# Client setup
cd ..\client
npm install
copy .env.example .env
```

### 2. Start All 3 Services (in Order)

Open 3 terminals (or run the `.bat` scripts on Windows):

1. **Terminal 1 — C Cryptographic Engine Daemon (`http://127.0.0.1:5005`):**
   ```bat
   start-daemon.bat
   ```
2. **Terminal 2 — Relay Server (`http://localhost:3001`, `ws://localhost:3001/ws`):**
   ```bat
   start-server.bat
   ```
3. **Terminal 3 — React Frontend (`http://localhost:5173`):**
   ```bat
   start-client.bat
   ```

Open **`http://localhost:5173`** in two browser windows/profiles, register two users, search to start a chat, and verify your 60-digit Safety Number under **Security**.

---

## 4. Running Tests

### C Cryptographic Engine Test Suite

Compile and run `crypto/tests/test_suite.c` (with `crypto/tests/libcrypto-3-x64.dll` in the directory):

```powershell
cd crypto\tests
.\test_suite.exe
```

Covers all 8 core layers: classical primitives, ML-KEM-1024 / ML-DSA-65, identity & prekeys, PQXDH handshake, Double Ratchet, ML-KEM Braid & Triple Ratchet, envelope serialization, and encrypted vault persistence.

### End-to-End Integration Suites (Relay + MongoDB Atlas + C Daemon)

With the C daemon (`:5005`) and relay server (`:3001`) running:

```powershell
powershell -ExecutionPolicy Bypass -File tests\test_persistence_lifecycle.ps1
powershell -ExecutionPolicy Bypass -File tests\test_conversation_dashboard.ps1
```

---

## 5. Cloud Deployment (Render + MongoDB Atlas)

The repository includes [render.yaml](render.yaml) to deploy the backend and frontend on **Render**:

1. In **MongoDB Atlas -> Network Access**, allow Render outbound connections (`0.0.0.0/0`).
2. Deploy **Relay Server** (`server/`):
   - Build command: `npm install --include=dev && npm run build`
   - Start command: `npm start`
   - Health check path: `/api/health`
   - Env vars: `NODE_ENV=production`, `MONGODB_URI`, `MONGODB_DB_NAME=SignalChatApp`, `JWT_SECRET`, `CORS_ORIGIN`
3. Deploy **Frontend** (`client/` as Static Site, publish `dist`):
   - Build command: `npm install --include=dev && npm run build`
   - Env vars: `VITE_API_URL`, `VITE_WS_URL` (`wss://...`), `VITE_CRYPTO_DAEMON_URL=http://127.0.0.1:5005`

> **Note:** Because encryption keys and plaintext never leave the user's device, each user connecting through the web UI requires the local C cryptographic daemon running on `127.0.0.1:5005`.

---

## 6. Security & Privacy Guarantees

1. **Zero-Knowledge Untrusted Relay:** The Node.js server and MongoDB database never receive plaintext messages or private cryptographic keys.
2. **Forward Secrecy & Break-In Recovery:** Guaranteed per message via the Double Ratchet.
3. **Post-Quantum Security:** Initial PQXDH agreement plus continuous ML-KEM-1024 Braid ratcheting.
4. **Identity Verification:** Symmetric 60-digit Safety Numbers derived via SHA-512 over both users' hybrid public identity keys (`X25519 + ML-DSA-65`).
