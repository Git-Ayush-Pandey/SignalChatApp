import './env.js';
import { MongoClient, Db, Collection } from 'mongodb';

export interface UserDoc {
  id: string;
  username: string;
  display_name: string;
  email: string;
  password_hash: string;
  created_at: number;
}

export interface IdentityKeyDoc {
  user_id: string;
  classical_identity_key: string;
  post_quantum_identity_key: string;
  signature_algorithm: string;
  key_version: number;
  updated_at: number;
}

export interface SignedPrekeyDoc {
  user_id: string;
  spk_id: number;
  classical_pub: string;
  pq_pub: string;
  signature: string;
  created_at: number;
}

export interface OneTimePrekeyDoc {
  user_id: string;
  opk_id: number;
  pub: string;
  consumed_at: number | null;
  consumed_by: string | null;
}

export interface EncryptedMessageDoc {
  id: string;
  conversation_id: string;
  sender_id: string;
  receiver_id: string;
  encrypted_payload: string;
  protocol_version: number;
  message_type: number;
  created_at: number;
  delivery_status: string;
}

export interface ContactDoc {
  user_id: string;
  contact_id: string;
  created_at: number;
}

let client: MongoClient | null = null;
let database: Db | null = null;

export function getDb(): Db {
  if (!database) {
    throw new Error('MongoDB not initialized. Call initDb() first.');
  }
  return database;
}

export function usersCol(): Collection<UserDoc> {
  return getDb().collection<UserDoc>('users');
}

export function identityKeysCol(): Collection<IdentityKeyDoc> {
  return getDb().collection<IdentityKeyDoc>('identity_keys');
}

export function signedPrekeysCol(): Collection<SignedPrekeyDoc> {
  return getDb().collection<SignedPrekeyDoc>('signed_prekeys');
}

export function oneTimePrekeysCol(): Collection<OneTimePrekeyDoc> {
  return getDb().collection<OneTimePrekeyDoc>('one_time_prekeys');
}

export function messagesCol(): Collection<EncryptedMessageDoc> {
  return getDb().collection<EncryptedMessageDoc>('encrypted_messages');
}

export function contactsCol(): Collection<ContactDoc> {
  return getDb().collection<ContactDoc>('contacts');
}

export async function initDb(): Promise<void> {
  if (database) return;

  const uri = process.env.MONGODB_URI;
  if (!uri) {
    throw new Error('MONGODB_URI environment variable is required.');
  }
  const dbName = process.env.MONGODB_DB_NAME || 'SignalChatApp';

  client = new MongoClient(uri);
  await client.connect();
  database = client.db(dbName);
  await database.command({ ping: 1 });

  await Promise.all([
    usersCol().createIndex({ id: 1 }, { unique: true }),
    usersCol().createIndex({ username: 1 }, { unique: true }),
    usersCol().createIndex({ email: 1 }, { unique: true }),
    identityKeysCol().createIndex({ user_id: 1 }, { unique: true }),
    signedPrekeysCol().createIndex({ user_id: 1, spk_id: 1 }, { unique: true }),
    oneTimePrekeysCol().createIndex({ user_id: 1, consumed_at: 1, opk_id: 1 }),
    messagesCol().createIndex({ id: 1 }, { unique: true }),
    messagesCol().createIndex({ conversation_id: 1, created_at: 1 }),
    messagesCol().createIndex({ receiver_id: 1, delivery_status: 1 }),
    messagesCol().createIndex({ receiver_id: 1, created_at: 1 }),
    contactsCol().createIndex({ user_id: 1, contact_id: 1 }, { unique: true }),
  ]);

  console.log(`[DB] Connected to MongoDB Atlas database: ${dbName}`);
}

export function getConversationId(u1: string, u2: string): string {
  return u1 < u2 ? `${u1}_${u2}` : `${u2}_${u1}`;
}

/**
 * Atomic one-time prekey consumption using MongoDB findOneAndUpdate
 */
export async function allocateOneTimePrekey(
  userId: string,
  consumerId: string
): Promise<{ opk_id: number; pub: string } | null> {
  const row = await oneTimePrekeysCol().findOneAndUpdate(
    { user_id: userId, consumed_at: null },
    { $set: { consumed_at: Date.now(), consumed_by: consumerId } },
    { sort: { opk_id: 1 }, returnDocument: 'before' }
  );

  if (!row) return null;
  return { opk_id: row.opk_id, pub: row.pub };
}
