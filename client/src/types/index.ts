export interface User {
  id: string;
  username: string;
  display_name: string;
  email: string;
  created_at: number;
  is_online?: boolean;
}

export interface Contact extends User {
  conversationId?: string;
  conversation_id?: string;
  otherParticipantId?: string;
  otherParticipantUsername?: string;
  otherParticipantDisplayName?: string;
  last_payload?: string;
  last_message?: string;
  last_activity?: number;
  latestMessageTimestamp?: number;
  unread_count?: number;
  unreadCount?: number;
  latest_message_is_outgoing?: boolean;
}

export interface Conversation {
  conversationId: string;
  otherParticipantId: string;
  otherParticipantUsername: string;
  otherParticipantDisplayName: string;
  otherParticipantEmail?: string;
  latestMessageId?: string;
  latestMessageTimestamp?: number;
  last_payload?: string;
  last_message?: string;
  unreadCount: number;
  is_online?: boolean;
  latest_message_is_outgoing?: boolean;
}

export interface DecryptedMessage {
  id: string;
  sender_id: string;
  receiver_id: string;
  plaintext: string;
  created_at: number;
  delivery_status: 'sending' | 'queued' | 'delivered' | 'read' | 'failed';
  active_pq_epoch?: number;
  safety_number?: string;
  is_outgoing: boolean;
}

export interface SessionSecurityInfo {
  peer_id: string;
  is_active: boolean;
  safety_number: string;
  peer_fingerprint: string;
  protocol: string;
  active_pq_epoch: number;
  total_sent: number;
  total_received: number;
  ratchet_ns: number;
  ratchet_nr: number;
}

