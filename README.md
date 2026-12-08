# Quantum-Secure Signal Protocol End-to-End Encrypted Chat Application

A full-stack one-to-one end-to-end encrypted (E2EE) messaging application implementing the **Signal Protocol** with **Post-Quantum Cryptography (PQC)** from the ground up in **C (C11)**, paired with a zero-knowledge **Node.js + WebSocket + MongoDB Cloud Atlas** relay server and a **React + TypeScript** WhatsApp-style chat interface.

> **Zero Built-in Signal Libraries:** This project does **not** use `@signalapp/libsignal-client`, `libsignal`, `signal-protocol-javascript`, `signal-cli`, or any third-party Signal SDK. The protocol state machine, PQXDH key agreement, Double Ratchet, ML-KEM Braid, Triple Ratchet, encrypted binary vault persistence, and envelope serialization are implemented from scratch in C.

---

## Table of Contents
1. [System Architecture & Trust Boundaries](#1-system-architecture--trust-boundaries)
2. [Cryptographic Primitives & Protocols (What, Use, Why)](#2-cryptographic-primitives--protocols-what-use-why)
3. [End-to-End Operational Flow Diagrams](#3-end-to-end-operational-flow-diagrams)
4. [Services, Modules & Storage Layers](#4-services-modules--storage-layers)
5. [API Reference (C Daemon & Relay Server)](#5-api-reference-c-daemon--relay-server)
6. [Directory Structure](#6-directory-structure)
7. [Local Setup & Running the Application](#7-local-setup--running-the-application)
8. [Testing & Verification](#8-testing--verification)
9. [Cloud Deployment (Render + MongoDB Atlas)](#9-cloud-deployment-render--mongodb-atlas)

---

## 1. System Architecture & Trust Boundaries

The system is intentionally split into **three independent services** so that **zero plaintext** and **zero private keys** ever touch the backend server or database.

```mermaid
flowchart LR
    subgraph AliceDevice["Alice Device (Trusted Client Boundary)"]
        A_UI["React + TypeScript Client (Port 5173 or Render Static)"]
        A_IDB[("Browser IndexedDB: signal_e2ee_userId")]
        A_Daemon["C Crypto Daemon: client_daemon.exe (127.0.0.1:5005)"]
        A_Vault[("Encrypted Binary Vault: vaults/alice.vault")]
        A_UI <-->|"Read/Write Decrypted History"| A_IDB
        A_UI <-->|"HTTP + PNA Headers (Local Plaintext Boundary)"| A_Daemon
        A_Daemon <-->|"AES-256-GCM Persist/Load"| A_Vault
    end

    subgraph Cloud["Untrusted Cloud Infrastructure"]
        Relay["Node.js + Express + ws Relay Server (Port 3001 or Render)"]
        Mongo[("MongoDB Cloud Atlas: SignalChatApp")]
        Relay <-->|"Ciphertext Envelopes, Public Keys, Presence"| Mongo
    end

    subgraph BobDevice["Bob Device (Trusted Client Boundary)"]
        B_UI["React + TypeScript Client"]
        B_IDB[("Browser IndexedDB: signal_e2ee_userId")]
        B_Daemon["C Crypto Daemon: client_daemon.exe (127.0.0.1:5005)"]
        B_Vault[("Encrypted Binary Vault: vaults/bob.vault")]
        B_UI <-->|"Read/Write Decrypted History"| B_IDB
        B_UI <-->|"HTTP + PNA Headers (Local Plaintext Boundary)"| B_Daemon
        B_Daemon <-->|"AES-256-GCM Persist/Load"| B_Vault
    end

    A_UI <-->|"HTTPS REST + WSS WebSocket (Ciphertext Only)"| Relay
    B_UI <-->|"HTTPS REST + WSS WebSocket (Ciphertext Only)"| Relay
```

### Why Three Separate Services?

| Component | What It Is | Primary Use | Why It Must Be Separate |
|---|---|---|---|
| **C Cryptographic Engine (`crypto/`)** | Native C11 HTTP daemon (`127.0.0.1:5005`) backed by OpenSSL 3 + PQClean ML-KEM/ML-DSA | Generates identity/prekey pairs, computes PQXDH handshakes, advances Double/Triple Ratchets, encrypts/decrypts payloads, and seals `.vault` files | Keeps cryptographic state and private keys strictly on the user's device in native C memory, isolated from both the cloud relay and browser JS |
| **Untrusted Relay Server (`server/`)** | Node.js + Express + `ws` backend backed by MongoDB Atlas | Authenticates users (JWT), distributes public prekey bundles, atomically allocates One-Time Prekeys, relays ciphertext in real time, and queues offline envelopes | Acts as an untrusted mail carrier so compromising the server or database exposes **only public keys and authenticated ciphertext**—never plaintext |
| **React Web Client (`client/`)** | React 19 + TypeScript + Vite SPA with IndexedDB local storage | Provides WhatsApp-style conversation list, user search, real-time messaging, vault unlock UI, and Safety Number inspection | Renders decrypted messages locally and caches them in IndexedDB because forward-secure ratchets delete old message keys after one use |

---

## 2. Cryptographic Primitives & Protocols (What, Use, Why)

| Layer / Algorithm | Definition (What It Is) | Use in This Application | Why We Use It |
|---|---|---|---|
| **X25519** | Elliptic-curve Diffie-Hellman key agreement over Curve25519 (32-byte keys) | Used for classical identity keys, signed prekeys, ephemeral handshake keys, and Double Ratchet DH steps | Fast, constant-time classical security proven across modern Signal deployments |
| **ML-KEM-1024** *(NIST FIPS 203)* | Module-Lattice-Based Key Encapsulation Mechanism (Category 5 post-quantum security) | Used inside PQXDH initial encapsulation and continuous ML-KEM Braid ratcheting | Protects against **"Harvest Now, Decrypt Later"** attacks where an adversary stores ciphertext today to break with a future quantum computer |
| **ML-DSA-65** *(NIST FIPS 204)* | Module-Lattice-Based Digital Signature Algorithm | Signs Signed Prekeys (SPK) and PQXDH initial handshake transcripts | Prevents quantum-capable attackers from forging identity keys or impersonating contacts via MitM |
| **PQXDH** | Post-Quantum Extended Triple Diffie-Hellman handshake protocol | Establishes the initial shared root key between Alice and Bob asynchronously—even if Bob is offline | Combines 3–4 X25519 DH computations with ML-KEM-1024 encapsulation into one `HKDF-SHA-512` transcript: `KM = 0xFF^32 \|\| DH1 \|\| DH2 \|\| DH3 [\|\| DH4] \|\| SS_PQ` |
| **Double Ratchet** | Symmetric KDF chain (HMAC-SHA-256) + ephemeral X25519 DH ratchet | Derives a unique single-use encryption key for every message and stores skipped keys for out-of-order packets | Provides **Forward Secrecy** (past messages stay safe if keys leak later) and **Break-in Recovery** (future messages heal on the next DH ratchet step) |
| **ML-KEM Braid & Triple Ratchet** | Stepped post-quantum key exchange layered over the Double Ratchet (`mlkem_braid.c`, `triple_ratchet.c`) | Splits a 1568-byte ML-KEM-1024 public key into **4 chunks of 392 bytes** embedded in `braid_chunk` headers across consecutive messages; once reassembled, mixes a fresh ML-KEM shared secret into the root key | Delivers **continuous post-quantum break-in recovery** without bloating every single message packet with a full 1.5 KB lattice key |
| **AES-256-GCM** | Authenticated Encryption with Associated Data (96-bit IV, 128-bit auth tag) | Encrypts every message payload and every user's `.vault` file on disk | Guarantees both confidentiality and tamper-proof integrity verification |
| **HKDF-SHA-512** | HMAC-based Extract-and-Expand Key Derivation Function | Derives PQXDH root keys, vault encryption keys from user passwords, and subkeys | Cryptographically separates key domains and binds transcript context |
| **60-Digit Safety Number** | Deterministic SHA-512 digest over both users' sorted public hybrid identity keys (`X25519 + ML-DSA-65`), formatted as 12×5 digits | Displayed in **Security** (`SecurityDrawer`) for each active conversation | Lets Alice and Bob compare numbers out-of-band to verify no Man-in-the-Middle substituted keys |

---

## 3. End-to-End Operational Flow Diagrams

### A. Registration, Encrypted Vault Creation & Key Publishing

**Why this flow matters:** Passwords authenticate the user to the relay (hashed with `bcrypt`) **and** separately unlock/encrypt the local `.vault` file via `HKDF-SHA-512`. Only **public** keys leave the C daemon for MongoDB Atlas.

```mermaid
sequenceDiagram
    actor User
    participant UI as React AuthModal
    participant C as C Daemon (127.0.0.1:5005)
    participant Vault as Local Disk (.vault)
    participant Relay as Relay Server (Node.js)
    participant DB as MongoDB Atlas

    User->>UI: Submit username, display_name, email, password
    UI->>Relay: POST /api/auth/register
    Relay->>DB: Insert user (bcrypt password_hash)
    Relay-->>UI: JWT token + user profile
    UI->>C: POST /api/vault/unlock (X-User-Profile, password)
    C->>C: Generate X25519 + ML-DSA-65 Identity & ML-KEM-1024 Prekeys
    C->>Vault: Encrypt vault with AES-256-GCM (HKDF from password)
    C-->>UI: Vault unlocked
    UI->>C: GET /api/vault/bundle
    C-->>UI: Public identity keys + signed prekey + OPK
    UI->>Relay: POST /api/keys/upload (Bearer JWT)
    Relay->>DB: Store in identity_keys, signed_prekeys, one_time_prekeys
```

### B. PQXDH Session Establishment & Silent Handshake (`message_type = 1`)

**Why `message_type = 1` is silent:** Initiating a session produces a `MSG_TYPE_HANDSHAKE_INIT` envelope carrying Alice's ephemeral key, ML-KEM ciphertext, and ML-DSA signature. Both clients handle `message_type = 1` in the background so users never see `"HANDSHAKE_INIT"` or `"Unable to decrypt"` bubbles in the chat thread, and unread counts ignore `message_type = 1`.

```mermaid
sequenceDiagram
    participant AliceUI as Alice Client
    participant AliceC as Alice C Daemon
    participant Relay as Relay Server + MongoDB
    participant BobC as Bob C Daemon
    participant BobUI as Bob Client

    AliceUI->>Relay: GET /api/keys/bundle/:bobId
    Relay->>Relay: Atomically consume 1 OPK (findOneAndUpdate)
    Relay-->>AliceUI: Bob public bundle
    AliceUI->>AliceC: POST /api/session/initiate
    AliceC->>AliceC: Verify ML-DSA-65 sig, run X25519 + ML-KEM-1024 PQXDH, init Triple Ratchet
    AliceC-->>AliceUI: Handshake Envelope (type = 1)
    AliceUI->>Relay: POST /api/messages/send (message_type = 1)
    Relay-->>BobUI: WebSocket encrypted_message (or queue in MongoDB)
    BobUI->>BobC: POST /api/message/decrypt?peer_id=aliceId
    BobC->>BobC: session_init_inbound + establish matching Triple Ratchet
    BobC-->>BobUI: Session active (returns 60-digit Safety Number)
    Note over BobUI: Handshake marked processed silently (never rendered as chat bubble)
```

### C. Encrypted Message Lifecycle (`message_type = 2`)

```mermaid
sequenceDiagram
    participant AliceUI as Alice ChatArea + App
    participant AliceIDB as Alice IndexedDB
    participant AliceC as Alice C Daemon
    participant Relay as Relay Server + MongoDB
    participant BobUI as Bob App
    participant BobC as Bob C Daemon
    participant BobIDB as Bob IndexedDB

    AliceUI->>AliceC: POST /api/message/encrypt (peer_id, plaintext)
    AliceC->>AliceC: Advance sending ratchet + AES-256-GCM + braid chunk
    AliceC-->>AliceUI: Authenticated Ciphertext Envelope
    AliceUI->>Relay: POST /api/messages/send (message_type = 2, ciphertext only)
    Relay->>Relay: Store ciphertext in encrypted_messages
    Relay-->>AliceUI: message_id + delivery_status
    AliceUI->>AliceIDB: Save confirmed plaintext message locally
    Relay-->>BobUI: WebSocket encrypted_message (or fetch on login)
    BobUI->>BobC: POST /api/message/decrypt (ciphertext envelope)
    BobC->>BobC: Advance receiving ratchet + verify GCM tag + save .vault
    BobC-->>BobUI: Decrypted plaintext + Safety Number
    BobUI->>BobIDB: Save decrypted message locally
    BobUI->>Relay: POST /api/messages/read
```

### D. Page Refresh, Daemon Restart & Vault Recovery Flow

**Why IndexedDB + `.vault` + `sessionStorage` work together:** Double Ratchet keys are deleted immediately after decryption for forward secrecy. If the UI tried to re-decrypt old server envelopes on refresh, decryption would fail. Therefore, plaintext history is cached locally in browser **IndexedDB**, ratchet state is persisted on disk in AES-256-GCM **`.vault`** files, and the active tab caches the vault password in **`sessionStorage`** (auto-cleared when the tab closes) so page reloads and C-daemon restarts recover seamlessly—while a new browser tab prompts securely via `VaultUnlockModal`.

```mermaid
flowchart TD
    Start["Page Load / 5s Engine Poll"] --> CheckJWT{"JWT in localStorage?"}
    CheckJWT -- No --> ShowAuth["Show AuthModal (Sign In / Register)"]
    CheckJWT -- Yes --> PingDaemon["GET http://127.0.0.1:5005/api/status"]
    PingDaemon -- Unreachable --> ShowOffline["Set engineOnline = false, show offline banner, preserve unsent text"]
    PingDaemon -- Reachable --> CheckUnlock{"status.unlocked === true?"}
    CheckUnlock -- Yes --> Sync["Load IndexedDB cache instantly + sync newer envelopes from Relay"]
    CheckUnlock -- No --> CheckSess{"Password in sessionStorage?"}
    CheckSess -- Yes --> AutoUnlock["POST /api/vault/unlock (auto-heal)"]
    AutoUnlock -- Success --> Sync
    AutoUnlock -- Fail --> ShowModal["Show VaultUnlockModal"]
    CheckSess -- No --> ShowModal
    ShowModal -->|"User enters password"| Sync
```

---

## 4. Services, Modules & Storage Layers

### Service 1: C Cryptographic Engine (`crypto/`)

| File | Definition / Responsibility | Why It Exists |
|---|---|---|
| `crypto/daemon/client_daemon.c` | Lightweight WinSock HTTP server on `127.0.0.1:5005` managing up to 128 in-memory `client_profile_t` vaults and CORS/PNA headers | Bridges browser `fetch()` requests to the native C cryptographic library while enforcing `Access-Control-Allow-Private-Network: true` for HTTPS frontends |
| `crypto/src/crypto.c` (`crypto.h`) | Wrappers around OpenSSL 3 (`X25519`, `HKDF-SHA-512`, `HMAC-SHA-256`, `SHA-512`, `AES-256-GCM`, Base64/Hex) and PQClean (`ML-KEM-1024`, `ML-DSA-65`) | Uses vetted cryptographic primitives rather than implementing raw finite-field/lattice arithmetic by hand |
| `crypto/src/identity.c` (`identity.h`) | Generates hybrid identity keys (`X25519` + `ML-DSA-65`), computes fingerprints, and computes symmetric 60-digit Safety Numbers | Provides dual classical + post-quantum user identity and MitM verification |
| `crypto/src/prekey.c` (`prekey.h`) | Generates and signs hybrid Signed Prekeys (`X25519` + `ML-KEM-1024`, signed with `ML-DSA-65`) and One-Time Prekeys (`OPK`) | Allows peers to establish sessions asynchronously when the recipient is offline |
| `crypto/src/pqxdh.c` (`pqxdh.h`) | Runs initiator and responder PQXDH key agreement and ML-DSA-65 signature verification | Produces the shared 32-byte post-quantum-hardened root secret |
| `crypto/src/double_ratchet.c` (`double_ratchet.h`) | Classical Signal Double Ratchet state machine with skipped message key table | Ensures per-message forward secrecy and handles out-of-order messages without key reuse |
| `crypto/src/mlkem_braid.c` (`mlkem_braid.h`) | Chunks 1568-byte ML-KEM-1024 keys across 4 packets (392 bytes/packet) and reassembles peer keys/ciphertexts | Enables continuous post-quantum ratcheting with minimal per-message packet bloat |
| `crypto/src/triple_ratchet.c` (`triple_ratchet.h`) | Orchestrates Double Ratchet + ML-KEM Braid epoch transitions (`active_pq_epoch`, `total_sent`, `total_received`) | Mixes completed post-quantum KEM secrets into the root key |
| `crypto/src/session.c` (`session.h`) | Manages `client_vault_t` sessions and encrypts/decrypts `vaults/<username>.vault` using `HKDF-SHA-512` + `AES-256-GCM` (wipes memory on auth failure) | Persists ratchet state safely across daemon restarts and rejects tampered vaults / wrong passwords |
| `crypto/src/message.c` (`message.h`) | Serializes and deserializes `message_envelope_t` JSON envelopes (`HANDSHAKE_INIT = 1`, `RATCHET_MESSAGE = 2`) | Gives Node.js and React a clean JSON envelope format while keeping binary keys Base64-encoded |

### Service 2: Zero-Knowledge Relay Server (`server/`)

| File | Definition / Responsibility | Why It Exists |
|---|---|---|
| `server/src/env.ts` | Zero-dependency `.env` file loader imported first across server modules | Loads local secrets from `server/.env` without overriding Render/cloud environment variables |
| `server/src/db.ts` | Connects to **MongoDB Cloud Atlas** (`SignalChatApp`), ensures unique/query indexes across 6 collections, and performs atomic OPK allocation (`findOneAndUpdate`) | Replaces local SQLite for persistent cloud deployment with zero C++ native build dependencies |
| `server/src/ws.ts` | WebSocket server at `/ws` with JWT authentication, 30s ping/pong heartbeat, live presence broadcasts, and offline message queue flushing | Delivers incoming encrypted messages and online/offline presence in real time |
| `server/src/server.ts` | Express REST API for auth, public key bundles, user discovery, conversation summaries, bidirectional contacts, and ciphertext relay + `CORS_ORIGIN` normalization | Coordinates clients cleanly while strictly never storing or logging plaintext |

#### MongoDB Atlas Collections (`SignalChatApp`)

| Collection | Key Fields & Indexes | Purpose |
|---|---|---|
| `users` | `id` (unique), `username` (unique), `email` (unique), `display_name`, `password_hash`, `created_at` | User accounts and `bcrypt` password hashes |
| `identity_keys` | `user_id` (unique), `classical_identity_key`, `post_quantum_identity_key`, `signature_algorithm`, `key_version` | Public hybrid identity keys |
| `signed_prekeys` | `(user_id, spk_id)` (unique), `classical_pub`, `pq_pub`, `signature` | Active ML-DSA-65-signed prekeys |
| `one_time_prekeys` | `(user_id, consumed_at, opk_id)`, `pub`, `consumed_by` | Atomically consumed one-time prekeys for PQXDH |
| `encrypted_messages` | `id` (unique), `(conversation_id, created_at)`, `(receiver_id, delivery_status)`, `sender_id`, `encrypted_payload`, `message_type`, `delivery_status` | Ciphertext envelopes only (`1 = Handshake`, `2 = Ratchet chat`) |
| `contacts` | `(user_id, contact_id)` (unique), `created_at` | Bidirectional conversation graph |

### Service 3: React + TypeScript Client (`client/`)

| File | Definition / Responsibility | Why It Exists |
|---|---|---|
| `client/src/App.tsx` | Root coordinator managing auth state, 5s C-daemon health/auto-heal polling, WebSocket subscriptions, handshake-first sync, and responsive two-panel layout | Orchestrates UI state, IndexedDB, local C daemon, and cloud relay together |
| `client/src/components/Navbar.tsx` | Top application bar with branding, **Security** modal trigger, current user pill, and logout button | Provides persistent navigation and quick access to identity verification |
| `client/src/components/Sidebar.tsx` | WhatsApp-style conversation list (`chats` mode) ordered by recency with unread counts/previews + user discovery (`new_chat` mode showing **Open Chat** vs **Start Chat**) | Lets users resume existing chats immediately on login without searching again |
| `client/src/components/ChatArea.tsx` | Active conversation header (mobile back button + online dot), offline-engine alert banner, message stream with delivery ticks, and message composer (preserves text if send fails) | Renders decrypted conversation history cleanly without technical clutter |
| `client/src/components/AuthModal.tsx` | Sign-in and registration modal handling both relay auth and local vault unlock / key bundle publishing | Coordinates two-step identity creation cleanly and supports delayed auto-heal if daemon starts later |
| `client/src/components/VaultUnlockModal.tsx` | Password prompt shown when a browser tab restores a JWT session while the local `.vault` is locked | Prevents locked-vault errors and recovers decryption once unlocked |
| `client/src/components/SecurityDrawer.tsx` | Modal displaying the shared **60-digit Safety Number**, verification toggle, PQC specs, and live Triple Ratchet counters (`active_pq_epoch`, `Ns`, `Nr`) | Enables out-of-band MitM verification and session inspection |
| `client/src/services/api.ts` | REST client targeting `VITE_API_URL` (`http://localhost:3001` fallback) with Bearer JWT header | Centralizes relay HTTP API calls |
| `client/src/services/cryptoEngine.ts` | HTTP client targeting `VITE_CRYPTO_DAEMON_URL` (`http://127.0.0.1:5005` fallback) + tab-scoped `sessionStorage` vault key helper | Abstracts all C daemon endpoints and refresh auto-unlock |
| `client/src/services/localStore.ts` | Browser **IndexedDB** (`signal_e2ee_<userId>`) manager (`messages` & `conversations` stores) + processed handshake ID tracking in `localStorage` | Persists decrypted message history locally and prevents re-processing consumed handshakes |
| `client/src/services/websocket.ts` | Auto-reconnecting WebSocket client targeting `VITE_WS_URL` (or derived from `VITE_API_URL`) | Streams real-time encrypted envelopes, delivery status updates, and online presence |

---

## 5. API Reference (C Daemon & Relay Server)

### Local C Crypto Daemon (`http://127.0.0.1:5005`)

Requests identify the active local user via `X-User-Profile: <username>`.

| Method & Path | Purpose |
|---|---|
| `GET /api/status` | Health check returning supported primitives and `{ user, unlocked }` |
| `POST /api/vault/unlock` | Decrypts `vaults/<username>.vault` with password (or initializes a new vault if none exists) |
| `POST /api/vault/lock` | Saves and wipes the user's in-memory vault |
| `GET /api/vault/status` | Reports whether `.vault` exists on disk and whether it is unlocked |
| `POST /api/vault/reset` | Wipes and deletes the user's vault profile |
| `GET /api/vault/bundle` | Exports public identity keys, signed prekey, and one-time prekey |
| `POST /api/session/initiate` | Runs PQXDH initiator handshake against peer's bundle and creates `MSG_TYPE_HANDSHAKE_INIT` envelope |
| `POST /api/session/receive_init` | Processes an inbound PQXDH handshake envelope directly |
| `POST /api/message/encrypt` | Encrypts plaintext using Triple Ratchet + AES-256-GCM and persists updated `.vault` |
| `POST /api/message/decrypt` | Auto-initializes inbound session on handshake or decrypts ratchet envelope and persists `.vault` |
| `GET /api/session/info?peer_id=...` | Returns `safety_number`, `peer_fingerprint`, `active_pq_epoch`, `ratchet_ns`, `ratchet_nr`, totals |

### Untrusted Relay Server (`http://localhost:3001` / Render)

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /api/health` | Public | Health check returning `{"status":"ok","database":"mongodb"}` |
| `POST /api/auth/register` | Public | Registers user, hashes password (`bcrypt`), returns JWT |
| `POST /api/auth/login` | Public | Verifies credentials, returns JWT |
| `GET /api/auth/me` | JWT | Returns authenticated user profile |
| `POST /api/keys/upload` | JWT | Stores/updates public `identity_keys`, `signed_prekeys`, and `one_time_prekeys` |
| `GET /api/keys/bundle/:userId` | JWT | Returns peer's public bundle and atomically consumes 1 OPK |
| `GET /api/users?q=...` | JWT | Case-insensitive user discovery search (lists up to 50 users) |
| `GET /api/conversations` | JWT | Returns ordered conversation summaries with unread counts (`message_type != 1`) and presence |
| `GET /api/contacts` | JWT | Compatibility alias returning contacts and conversation summaries |
| `POST /api/contacts/add` | JWT | Creates bidirectional contact records |
| `POST /api/messages/send` | JWT | Stores ciphertext envelope in MongoDB and pushes over WebSocket if peer is online |
| `GET /api/messages/conversation/:peerId` | JWT | Incremental ciphertext sync (`?after=&limit=`) and queued -> delivered updates |
| `POST /api/messages/read` | JWT | Marks incoming messages in the conversation as `read` |

---

## 6. Directory Structure

```
Signal-chat-app/
├── crypto/
│   ├── include/                 # C11 protocol & vault headers
│   ├── src/                     # Signal PQXDH, ratchets, vault, envelope implementations
│   ├── pqc/                     # Vetted PQClean C sources (mlkem1024, mldsa65, common)
│   ├── daemon/client_daemon.c   # Local WinSock HTTP daemon source
│   ├── tests/test_suite.c       # 8-module C unit & protocol test suite
│   └── bin/                     # Precompiled Windows client_daemon.exe + OpenSSL DLL
├── server/
│   ├── src/                     # env.ts, db.ts, ws.ts, server.ts
│   ├── .env.example             # Server environment template
│   ├── tsconfig.json
│   └── package.json
├── client/
│   ├── src/
│   │   ├── components/          # Navbar, Sidebar, ChatArea, AuthModal, VaultUnlockModal, SecurityDrawer
│   │   ├── services/            # api.ts, cryptoEngine.ts, localStore.ts, websocket.ts
│   │   ├── types/               # Shared TypeScript interfaces
│   │   └── App.tsx
│   ├── .env.example             # Frontend environment template
│   ├── vite.config.ts
│   └── package.json
├── tests/
│   ├── test_persistence_lifecycle.ps1     # 8-scenario E2EE & vault lifecycle suite
│   └── test_conversation_dashboard.ps1    # 7-scenario dashboard, sorting & zero-plaintext audit
├── render.yaml                  # Render Blueprint (Node Web Service + React Static Site)
├── start-daemon.bat             # Starts C Crypto Daemon on 127.0.0.1:5005
├── start-server.bat             # Starts Relay Server on localhost:3001
└── start-client.bat             # Starts Vite Frontend on localhost:5173
```

---

## 7. Local Setup & Running the Application

### Prerequisites
- **Node.js** v20+ (tested on Node v22 / v24) and `npm`
- **MongoDB Atlas** cluster (or compatible MongoDB URI)
- **MinGW-w64 GCC + OpenSSL 3.x** *(only required if recompiling C source files; Windows `crypto/bin/client_daemon.exe` is already included)*

### Step 1: Configure Environment Files & Install Dependencies

```powershell
# 1. Server
cd server
npm install
copy .env.example .env
# Edit server/.env and set MONGODB_URI, MONGODB_DB_NAME, JWT_SECRET, CORS_ORIGIN
npm run build

# 2. Client
cd ..\client
npm install
copy .env.example .env
```

### Step 2: Start All Three Services (In Order)

1. **C Cryptographic Engine Daemon (`http://127.0.0.1:5005`):**
   ```bat
   start-daemon.bat
   ```
2. **Untrusted Relay Server (`http://localhost:3001` & `ws://localhost:3001/ws`):**
   ```bat
   start-server.bat
   ```
3. **React Frontend (`http://localhost:5173`):**
   ```bat
   start-client.bat
   ```

Open **`http://localhost:5173`** in two separate browser windows/profiles, register two accounts, click **New Chat (`+`)** to find each other, and start messaging.

---

## 8. Testing & Verification

### C Cryptographic Engine Suite (`8 passed, 0 failed`)
```powershell
cd crypto\tests
.\test_suite.exe
```
Tests classical primitives, ML-KEM-1024 / ML-DSA-65, hybrid identity & Safety Numbers, PQXDH, Double Ratchet, ML-KEM Braid & Triple Ratchet, envelope JSON serialization, and AES-256-GCM `.vault` file recovery.

### End-to-End Integration Suites (PowerShell)
With the C daemon (`:5005`) and relay server (`:3001`) running:
```powershell
powershell -ExecutionPolicy Bypass -File tests\test_persistence_lifecycle.ps1
powershell -ExecutionPolicy Bypass -File tests\test_conversation_dashboard.ps1
```
Covers registration, vault lock/unlock persistence, offline queued decryption, wrong-password rejection, conversation sorting, unread counters, and direct MongoDB Atlas audits confirming **zero plaintext** stored on the server.

---

## 9. Cloud Deployment (Render + MongoDB Atlas)

[render.yaml](render.yaml) defines both cloud services:

1. **MongoDB Atlas Network Access:** Add `0.0.0.0/0` in **Security -> Network Access** so Render's dynamic IPs can connect.
2. **Relay Backend (Render Web Service):**
   - **Root Directory:** `server`
   - **Build Command:** `npm install --include=dev && npm run build`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/api/health`
   - **Env Vars:** `NODE_ENV=production`, `MONGODB_URI`, `MONGODB_DB_NAME=SignalChatApp`, `JWT_SECRET`, `CORS_ORIGIN=<exact frontend https URL>`
3. **Frontend (Render Static Site):**
   - **Root Directory:** `client`
   - **Build Command:** `npm install --include=dev && npm run build`
   - **Publish Directory:** `dist`
   - **Redirects / Rewrites:** `/*` -> `/index.html` (`Rewrite`)
   - **Env Vars:** `VITE_API_URL=https://<backend>.onrender.com`, `VITE_WS_URL=wss://<backend>.onrender.com/ws`, `VITE_CRYPTO_DAEMON_URL=http://127.0.0.1:5005`

> **Important Client Requirement:** Because all private keys and message encryption/decryption stay strictly inside the local C daemon, each user visiting the deployed HTTPS frontend must run `start-daemon.bat` (`client_daemon.exe 5005`) locally and click **Allow** when the browser prompts for local network / device app access.
