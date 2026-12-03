const BACKEND_URL = import.meta.env.VITE_API_URL || 'http://localhost:3001';

export class ApiService {
  private static getToken(): string | null {
    return localStorage.getItem('signal_jwt_token');
  }

  private static getHeaders() {
    const token = this.getToken();
    return {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    };
  }

  static async register(data: any) {
    const res = await fetch(`${BACKEND_URL}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Registration failed');
    localStorage.setItem('signal_jwt_token', json.token);
    return json;
  }

  static async login(data: any) {
    const res = await fetch(`${BACKEND_URL}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Login failed');
    localStorage.setItem('signal_jwt_token', json.token);
    return json;
  }

  static async getMe() {
    const res = await fetch(`${BACKEND_URL}/api/auth/me`, {
      headers: this.getHeaders(),
    });
    if (!res.ok) throw new Error('Failed to get current user');
    return res.json();
  }

  static async uploadKeyBundle(bundle: any) {
    const res = await fetch(`${BACKEND_URL}/api/keys/upload`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify(bundle),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Failed to publish keys');
    return json;
  }

  static async fetchPrekeyBundle(targetUserId: string) {
    const res = await fetch(`${BACKEND_URL}/api/keys/bundle/${targetUserId}`, {
      headers: this.getHeaders(),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Prekey bundle not available');
    return json;
  }

  static async searchUsers(query: string = '') {
    const res = await fetch(`${BACKEND_URL}/api/users?q=${encodeURIComponent(query)}`, {
      headers: this.getHeaders(),
    });
    if (!res.ok) throw new Error('Search failed');
    return res.json();
  }

  static async fetchContacts() {
    const res = await fetch(`${BACKEND_URL}/api/contacts`, {
      headers: this.getHeaders(),
    });
    if (!res.ok) throw new Error('Failed to fetch contacts');
    return res.json();
  }

  static async fetchConversations() {
    const res = await fetch(`${BACKEND_URL}/api/conversations`, {
      headers: this.getHeaders(),
    });
    if (!res.ok) throw new Error('Failed to fetch conversations');
    return res.json();
  }

  static async addContact(contactId: string) {
    const res = await fetch(`${BACKEND_URL}/api/contacts/add`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ contact_id: contactId }),
    });
    if (!res.ok) throw new Error('Failed to add contact');
    return res.json();
  }

  static async sendEncryptedPayload(receiverId: string, encryptedPayload: string, messageType: number = 2) {
    const res = await fetch(`${BACKEND_URL}/api/messages/send`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({
        receiver_id: receiverId,
        encrypted_payload: encryptedPayload,
        message_type: messageType,
      }),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Failed to relay encrypted message');
    return json;
  }

  static async fetchConversationEnvelopes(peerId: string, after: number = 0, limit: number = 200) {
    const res = await fetch(`${BACKEND_URL}/api/messages/conversation/${peerId}?after=${after}&limit=${limit}`, {
      headers: this.getHeaders(),
    });
    if (!res.ok) throw new Error('Failed to fetch messages');
    return res.json();
  }

  static async markAsRead(peerId: string) {
    const res = await fetch(`${BACKEND_URL}/api/messages/read`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ peer_id: peerId }),
    });
    if (!res.ok) throw new Error('Failed to mark messages as read');
    return res.json();
  }
}

