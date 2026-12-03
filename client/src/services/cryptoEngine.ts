const CRYPTO_DAEMON_URL = import.meta.env.VITE_CRYPTO_DAEMON_URL || 'http://127.0.0.1:5005';

export interface CryptoEngineStatus {
  status: string;
  engine: string;
  version: string;
  primitives: {
    classical_dh: string;
    post_quantum_kem: string;
    post_quantum_sig: string;
    aead: string;
    kdf: string;
  };
  user: string;
  unlocked: boolean;
}

export class CryptoEngineService {
  private static getHeaders(username: string) {
    return {
      'Content-Type': 'application/json',
      'X-User-Profile': username,
    };
  }

  static async checkStatus(username: string): Promise<CryptoEngineStatus> {
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/status`, {
      headers: this.getHeaders(username),
    });
    if (!res.ok) throw new Error('C Cryptographic Engine Daemon unreachable');
    return res.json();
  }

  private static getVaultKeyStorageKey(username: string) {
    return `signal_vault_key_${username}`;
  }

  static setSessionVaultKey(username: string, password: string) {
    try {
      sessionStorage.setItem(this.getVaultKeyStorageKey(username), password);
    } catch {
      // Ignore storage restrictions
    }
  }

  static getSessionVaultKey(username: string): string | null {
    try {
      return sessionStorage.getItem(this.getVaultKeyStorageKey(username));
    } catch {
      return null;
    }
  }

  static clearSessionVaultKey(username: string) {
    try {
      sessionStorage.removeItem(this.getVaultKeyStorageKey(username));
    } catch {
      // Ignore storage restrictions
    }
  }

  static async unlockVault(username: string, password?: string) {
    const resolvedPassword = password ?? this.getSessionVaultKey(username);
    if (!resolvedPassword) {
      throw new Error('VAULT_PASSWORD_REQUIRED');
    }

    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/vault/unlock`, {
      method: 'POST',
      headers: this.getHeaders(username),
      body: JSON.stringify({ password: resolvedPassword }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      if (res.status === 401) {
        this.clearSessionVaultKey(username);
      }
      throw new Error(err.error || 'Failed to unlock C engine vault');
    }
    this.setSessionVaultKey(username, resolvedPassword);
    return res.json();
  }

  static async lockVault(username: string) {
    this.clearSessionVaultKey(username);
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/vault/lock`, {
      method: 'POST',
      headers: this.getHeaders(username),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to lock C engine vault');
    }
    return res.json();
  }

  static async getVaultStatus(username: string) {
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/vault/status`, {
      headers: this.getHeaders(username),
    });
    if (!res.ok) throw new Error('Failed to query vault status');
    return res.json();
  }

  static async resetVault(username: string) {
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/vault/reset`, {
      method: 'POST',
      headers: this.getHeaders(username),
    });
    if (!res.ok) throw new Error('Failed to reset vault');
    return res.json();
  }

  static async getPublicBundle(username: string) {
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/vault/bundle`, {
      headers: this.getHeaders(username),
    });
    if (!res.ok) throw new Error('Failed to export public prekey bundle from C engine');
    return res.json();
  }

  static async initiateSession(username: string, peerId: string, peerBundle: any, senderId?: string) {
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/session/initiate`, {
      method: 'POST',
      headers: this.getHeaders(username),
      body: JSON.stringify({
        peer_id: peerId,
        sender_id: senderId || username,
        identity_key: peerBundle.identity_key,
        post_quantum_identity_key: peerBundle.post_quantum_identity_key,
        spk_id: peerBundle.signed_prekey.spk_id,
        classical_pub: peerBundle.signed_prekey.classical_pub,
        pq_pub: peerBundle.signed_prekey.pq_pub,
        signature: peerBundle.signed_prekey.signature,
        opk_id: peerBundle.one_time_prekey?.opk_id || 0,
        pub: peerBundle.one_time_prekey?.pub || '',
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to initiate PQXDH session in C engine');
    }
    return res.json();
  }

  static async receiveInitSession(username: string, envelopeJson: string, peerId?: string) {
    const url = peerId ? `${CRYPTO_DAEMON_URL}/api/session/receive_init?peer_id=${encodeURIComponent(peerId)}` : `${CRYPTO_DAEMON_URL}/api/session/receive_init`;
    const res = await fetch(url, {
      method: 'POST',
      headers: this.getHeaders(username),
      body: envelopeJson,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || 'Failed to process initial handshake envelope in C engine');
    }
    return res.json();
  }

  static async encryptMessage(username: string, peerId: string, plaintext: string, senderId?: string) {
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/message/encrypt`, {
      method: 'POST',
      headers: this.getHeaders(username),
      body: JSON.stringify({
        peer_id: peerId,
        sender_id: senderId || username,
        plaintext,
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || 'C engine message encryption failed');
    }
    return res.json();
  }

  static async decryptMessage(username: string, envelopeJson: string, peerId?: string) {
    const url = peerId ? `${CRYPTO_DAEMON_URL}/api/message/decrypt?peer_id=${encodeURIComponent(peerId)}` : `${CRYPTO_DAEMON_URL}/api/message/decrypt`;
    const res = await fetch(url, {
      method: 'POST',
      headers: this.getHeaders(username),
      body: envelopeJson,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || 'C engine message decryption failed');
    }
    return res.json();
  }

  static async getSessionSecurityInfo(username: string, peerId: string) {
    const res = await fetch(`${CRYPTO_DAEMON_URL}/api/session/info?peer_id=${encodeURIComponent(peerId)}`, {
      headers: this.getHeaders(username),
    });
    if (!res.ok) return null;
    return res.json();
  }
}

