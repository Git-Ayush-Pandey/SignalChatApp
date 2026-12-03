import { DecryptedMessage, Contact } from '../types';

const DB_PREFIX = 'signal_e2ee_';
const DB_VERSION = 1;

export class LocalStoreService {
  private static dbInstance: IDBDatabase | null = null;
  private static currentUserId: string | null = null;

  static async init(userId: string): Promise<void> {
    if (this.dbInstance && this.currentUserId === userId) {
      return;
    }

    if (this.dbInstance) {
      this.dbInstance.close();
      this.dbInstance = null;
    }

    this.currentUserId = userId;
    const dbName = `${DB_PREFIX}${userId}`;

    return new Promise((resolve, reject) => {
      const request = indexedDB.open(dbName, DB_VERSION);

      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;

        // Messages store
        if (!db.objectStoreNames.contains('messages')) {
          const msgStore = db.createObjectStore('messages', { keyPath: 'id' });
          msgStore.createIndex('conversation_id', 'conversation_id', { unique: false });
          msgStore.createIndex('created_at', 'created_at', { unique: false });
          msgStore.createIndex('conversation_created', ['conversation_id', 'created_at'], { unique: false });
        }

        // Conversations store
        if (!db.objectStoreNames.contains('conversations')) {
          db.createObjectStore('conversations', { keyPath: 'id' });
        }
      };

      request.onsuccess = (event) => {
        this.dbInstance = (event.target as IDBOpenDBRequest).result;
        resolve();
      };

      request.onerror = (event) => {
        console.error('IndexedDB open error:', (event.target as IDBOpenDBRequest).error);
        reject((event.target as IDBOpenDBRequest).error);
      };
    });
  }

  static getConversationId(u1: string, u2: string): string {
    return u1 < u2 ? `${u1}_${u2}` : `${u2}_${u1}`;
  }

  static async saveMessage(msg: DecryptedMessage): Promise<void> {
    if (!this.dbInstance) return;

    return new Promise((resolve, reject) => {
      const tx = this.dbInstance!.transaction('messages', 'readwrite');
      const store = tx.objectStore('messages');
      const convId = (msg as any).conversation_id || this.getConversationId(msg.sender_id, msg.receiver_id);
      const record = { ...msg, conversation_id: convId };

      const req = store.put(record);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }

  static async saveMessages(msgs: DecryptedMessage[]): Promise<void> {
    if (!this.dbInstance || msgs.length === 0) return;

    return new Promise((resolve, reject) => {
      const tx = this.dbInstance!.transaction('messages', 'readwrite');
      const store = tx.objectStore('messages');

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);

      for (const msg of msgs) {
        const convId = (msg as any).conversation_id || this.getConversationId(msg.sender_id, msg.receiver_id);
        store.put({ ...msg, conversation_id: convId });
      }
    });
  }

  static async getMessages(peerId: string): Promise<DecryptedMessage[]> {
    if (!this.dbInstance || !this.currentUserId) return [];

    const convId = this.getConversationId(this.currentUserId, peerId);

    return new Promise((resolve, reject) => {
      const tx = this.dbInstance!.transaction('messages', 'readonly');
      const store = tx.objectStore('messages');
      const index = store.index('conversation_id');
      const req = index.getAll(IDBKeyRange.only(convId));

      req.onsuccess = () => {
        const list = (req.result || []) as DecryptedMessage[];
        const visible = list.filter((m) => m.plaintext !== 'HANDSHAKE_INIT');
        visible.sort((a, b) => a.created_at - b.created_at);
        resolve(visible);
      };
      req.onerror = () => reject(req.error);
    });
  }

  static async getLastMessage(peerId: string): Promise<DecryptedMessage | null> {
    const msgs = await this.getMessages(peerId);
    if (msgs.length === 0) return null;
    return msgs[msgs.length - 1];
  }

  static async getLastMessageTimestamp(peerId: string): Promise<number> {
    if (!this.dbInstance || !this.currentUserId) return 0;

    const msgs = await this.getMessages(peerId);
    if (msgs.length === 0) return 0;
    return msgs[msgs.length - 1].created_at;
  }

  static async hasMessage(id: string): Promise<boolean> {
    if (!this.dbInstance) return false;

    return new Promise((resolve) => {
      const tx = this.dbInstance!.transaction('messages', 'readonly');
      const store = tx.objectStore('messages');
      const req = store.get(id);

      req.onsuccess = () => resolve(!!req.result);
      req.onerror = () => resolve(false);
    });
  }

  static async getMessage(id: string): Promise<DecryptedMessage | null> {
    if (!this.dbInstance) return null;

    return new Promise((resolve) => {
      const tx = this.dbInstance!.transaction('messages', 'readonly');
      const store = tx.objectStore('messages');
      const req = store.get(id);

      req.onsuccess = () => resolve((req.result as DecryptedMessage) || null);
      req.onerror = () => resolve(null);
    });
  }

  static async deleteMessage(id: string): Promise<void> {
    if (!this.dbInstance) return;

    return new Promise((resolve) => {
      const tx = this.dbInstance!.transaction('messages', 'readwrite');
      const store = tx.objectStore('messages');
      const req = store.delete(id);

      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
    });
  }

  private static getHandshakeStorageKey(): string | null {
    return this.currentUserId ? `signal_handshakes_${this.currentUserId}` : null;
  }

  static hasProcessedHandshake(id: string): boolean {
    const key = this.getHandshakeStorageKey();
    if (!key) return false;
    try {
      const raw = localStorage.getItem(key);
      if (!raw) return false;
      const ids: string[] = JSON.parse(raw);
      return ids.includes(id);
    } catch {
      return false;
    }
  }

  static markHandshakeProcessed(id: string): void {
    const key = this.getHandshakeStorageKey();
    if (!key) return;
    try {
      const raw = localStorage.getItem(key);
      const ids: string[] = raw ? JSON.parse(raw) : [];
      if (!ids.includes(id)) {
        ids.push(id);
        if (ids.length > 500) ids.shift();
        localStorage.setItem(key, JSON.stringify(ids));
      }
    } catch {
      // Ignore storage quota errors
    }
  }

  static async updateMessageStatus(id: string, status: string): Promise<void> {
    if (!this.dbInstance) return;

    return new Promise((resolve, reject) => {
      const tx = this.dbInstance!.transaction('messages', 'readwrite');
      const store = tx.objectStore('messages');
      const req = store.get(id);

      req.onsuccess = () => {
        const msg = req.result;
        if (msg) {
          msg.delivery_status = status;
          store.put(msg);
        }
        resolve();
      };
      req.onerror = () => reject(req.error);
    });
  }

  static async saveContacts(contacts: Contact[]): Promise<void> {
    if (!this.dbInstance || contacts.length === 0) return;

    return new Promise((resolve, reject) => {
      const tx = this.dbInstance!.transaction('conversations', 'readwrite');
      const store = tx.objectStore('conversations');

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);

      for (const c of contacts) {
        store.put(c);
      }
    });
  }

  static async enrichContactsWithPreviews(contacts: Contact[]): Promise<Contact[]> {
    const enriched: Contact[] = [];
    for (const c of contacts) {
      const lastMsg = await this.getLastMessage(c.id);
      if (lastMsg) {
        enriched.push({
          ...c,
          last_message: lastMsg.plaintext,
          last_activity: Math.max(c.last_activity || 0, lastMsg.created_at),
          latest_message_is_outgoing: lastMsg.is_outgoing
        });
      } else {
        enriched.push(c);
      }
    }
    enriched.sort((a, b) => (b.last_activity || 0) - (a.last_activity || 0));
    return enriched;
  }

  static async getContacts(): Promise<Contact[]> {
    if (!this.dbInstance) return [];

    const rawContacts = await new Promise<Contact[]>((resolve, reject) => {
      const tx = this.dbInstance!.transaction('conversations', 'readonly');
      const store = tx.objectStore('conversations');
      const req = store.getAll();

      req.onsuccess = () => resolve((req.result || []) as Contact[]);
      req.onerror = () => reject(req.error);
    });

    return this.enrichContactsWithPreviews(rawContacts);
  }

  static async clearForUser(): Promise<void> {
    if (this.dbInstance) {
      this.dbInstance.close();
      this.dbInstance = null;
    }
    this.currentUserId = null;
  }
}

