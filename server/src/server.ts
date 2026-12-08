import './env.js';
import express, { Request, Response, NextFunction } from 'express';
import http from 'http';
import cors from 'cors';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';

import {
  initDb,
  usersCol,
  identityKeysCol,
  signedPrekeysCol,
  oneTimePrekeysCol,
  messagesCol,
  contactsCol,
  allocateOneTimePrekey,
  getConversationId,
} from './db.js';
import { setupWebSocket, JWT_SECRET, sendToUser, isUserOnline } from './ws.js';

const app = express();
const server = http.createServer(app);

const corsOrigins = process.env.CORS_ORIGIN
  ? process.env.CORS_ORIGIN.split(',')
      .map((o) => o.trim().replace(/\/+$/, ''))
      .filter(Boolean)
  : [];

app.use(
  cors({
    origin: corsOrigins.length > 0 && !corsOrigins.includes('*') ? corsOrigins : true,
    credentials: true,
  })
);
app.use(express.json({ limit: '10mb' }));

// Health check endpoint (useful for Render / cloud monitoring)
app.get('/api/health', (_req: Request, res: Response) => {
  return res.json({ status: 'ok', database: 'mongodb' });
});

// Auth middleware
interface AuthRequest extends Request {
  user?: { id: string; username: string };
}

function authMiddleware(req: AuthRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing or invalid token' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET) as { id: string; username: string };
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ error: 'Token expired or invalid' });
  }
}

// ----------------------------------------------------
// AUTH ROUTES
// ----------------------------------------------------

app.post('/api/auth/register', async (req: Request, res: Response) => {
  try {
    const { username, display_name, email, password, confirmPassword } = req.body;

    if (!username || !display_name || !email || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    if (password !== confirmPassword) {
      return res.status(400).json({ error: 'Passwords do not match' });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters' });
    }

    const existing = await usersCol().findOne({ $or: [{ username }, { email }] });
    if (existing) {
      return res.status(400).json({ error: 'Username or email already taken' });
    }

    const saltRounds = 12;
    const password_hash = await bcrypt.hash(password, saltRounds);
    const id = uuidv4();
    const created_at = Date.now();

    await usersCol().insertOne({
      id,
      username,
      display_name,
      email,
      password_hash,
      created_at,
    });

    const token = jwt.sign({ id, username }, JWT_SECRET, { expiresIn: '7d' });

    console.log(`[AUTH] Registered new user: ${username} (${id})`);
    return res.json({
      user: { id, username, display_name, email, created_at },
      token,
    });
  } catch (err: any) {
    console.error('[AUTH] Registration error:', err);
    return res.status(500).json({ error: err.message || 'Registration failed' });
  }
});

app.post('/api/auth/login', async (req: Request, res: Response) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password required' });
    }

    const user = await usersCol().findOne({ $or: [{ username }, { email: username }] });
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });

    console.log(`[AUTH] Logged in: ${user.username}`);
    return res.json({
      user: {
        id: user.id,
        username: user.username,
        display_name: user.display_name,
        email: user.email,
        created_at: user.created_at,
      },
      token,
    });
  } catch (err: any) {
    console.error('[AUTH] Login error:', err);
    return res.status(500).json({ error: 'Login failed' });
  }
});

app.get('/api/auth/me', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const user = await usersCol().findOne(
      { id: req.user!.id },
      { projection: { _id: 0, password_hash: 0 } }
    );
    if (!user) return res.status(404).json({ error: 'User not found' });
    return res.json({ user });
  } catch (err: any) {
    console.error('[AUTH] /me error:', err);
    return res.status(500).json({ error: 'Failed to load profile' });
  }
});

// ----------------------------------------------------
// KEY MANAGEMENT ROUTES
// ----------------------------------------------------

/**
 * Client uploads its public key bundle (Identity keys, Signed Prekey, OPKs).
 * NOTE: Private keys NEVER leave client.
 */
app.post('/api/keys/upload', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const userId = req.user!.id;
    const { identity_key, post_quantum_identity_key, signed_prekey, one_time_prekeys } = req.body;

    if (!identity_key || !post_quantum_identity_key || !signed_prekey) {
      return res.status(400).json({ error: 'Incomplete key bundle data' });
    }

    const now = Date.now();

    // 1. Identity keys
    const existingId = await identityKeysCol().findOne({ user_id: userId });
    let version = 1;
    if (existingId) {
      version =
        existingId.classical_identity_key !== identity_key
          ? existingId.key_version + 1
          : existingId.key_version;
    }

    await identityKeysCol().updateOne(
      { user_id: userId },
      {
        $set: {
          user_id: userId,
          classical_identity_key: identity_key,
          post_quantum_identity_key,
          signature_algorithm: 'ML-DSA-65',
          key_version: version,
          updated_at: now,
        },
      },
      { upsert: true }
    );

    // 2. Signed Prekey
    await signedPrekeysCol().updateOne(
      { user_id: userId, spk_id: signed_prekey.spk_id },
      {
        $set: {
          user_id: userId,
          spk_id: signed_prekey.spk_id,
          classical_pub: signed_prekey.classical_pub,
          pq_pub: signed_prekey.pq_pub,
          signature: signed_prekey.signature,
          created_at: now,
        },
      },
      { upsert: true }
    );

    // 3. One-time prekeys
    if (Array.isArray(one_time_prekeys) && one_time_prekeys.length > 0) {
      await oneTimePrekeysCol().insertMany(
        one_time_prekeys.map((opk: any) => ({
          user_id: userId,
          opk_id: opk.opk_id,
          pub: opk.pub,
          consumed_at: null,
          consumed_by: null,
        }))
      );
    }

    console.log(`[KEYS] Published key bundle for user ${req.user!.username}`);
    return res.json({ status: 'keys_published', user_id: userId });
  } catch (err: any) {
    console.error('[KEYS] Upload error:', err);
    return res.status(500).json({ error: 'Failed to upload key bundle' });
  }
});

/**
 * Fetch a user's prekey bundle for initiating PQXDH session.
 * Atomically consumes 1 OPK.
 */
app.get('/api/keys/bundle/:userId', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const targetUserId = req.params.userId as string;
    const requesterId = req.user!.id;

    // 1. Identity Key
    const idKey = await identityKeysCol().findOne({ user_id: targetUserId });
    if (!idKey) {
      return res.status(404).json({ error: 'User has not published cryptographic identity' });
    }

    // 2. Active Signed Prekey
    const spk = await signedPrekeysCol()
      .find({ user_id: targetUserId })
      .sort({ spk_id: -1 })
      .limit(1)
      .next();

    if (!spk) {
      return res.status(404).json({ error: 'User has no active signed prekey' });
    }

    // 3. Atomically allocate OPK
    const opk = await allocateOneTimePrekey(targetUserId, requesterId);

    const bundle = {
      user_id: targetUserId,
      identity_key: idKey.classical_identity_key,
      post_quantum_identity_key: idKey.post_quantum_identity_key,
      signature_algorithm: idKey.signature_algorithm,
      key_version: idKey.key_version,
      signed_prekey: {
        spk_id: spk.spk_id,
        classical_pub: spk.classical_pub,
        pq_pub: spk.pq_pub,
        signature: spk.signature,
      },
      one_time_prekey: opk
        ? {
            has_opk: true,
            opk_id: opk.opk_id,
            pub: opk.pub,
          }
        : {
            has_opk: false,
            opk_id: 0,
            pub: '',
          },
    };

    console.log(`[KEYS] Distributed key bundle of ${targetUserId} to ${requesterId} (OPK: ${opk ? opk.opk_id : 'exhausted'})`);
    return res.json(bundle);
  } catch (err: any) {
    console.error('[KEYS] Bundle fetch error:', err);
    return res.status(500).json({ error: 'Failed to fetch prekey bundle' });
  }
});

// ----------------------------------------------------
// USERS & CONTACTS ROUTES
// ----------------------------------------------------

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

app.get('/api/users', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const q = (req.query.q as string) || '';
    const currentUserId = req.user!.id;

    const filter: any = { id: { $ne: currentUserId } };
    if (q.trim()) {
      const regex = new RegExp(escapeRegex(q.trim()), 'i');
      filter.$or = [{ username: regex }, { display_name: regex }];
    }

    const users = await usersCol()
      .find(filter, { projection: { _id: 0, password_hash: 0 } })
      .sort({ username: 1 })
      .limit(50)
      .toArray();

    const results = users.map((u) => ({
      ...u,
      is_online: isUserOnline(u.id),
    }));

    return res.json({ users: results });
  } catch (err: any) {
    console.error('[USERS] Search error:', err);
    return res.status(500).json({ error: 'Failed to search users' });
  }
});

async function getConversationSummaries(currentUserId: string) {
  const [contactRows, incomingSenders, outgoingReceivers] = await Promise.all([
    contactsCol().find({ user_id: currentUserId }).toArray(),
    messagesCol().distinct('sender_id', { receiver_id: currentUserId }),
    messagesCol().distinct('receiver_id', { sender_id: currentUserId }),
  ]);

  const contactTimestampMap = new Map<string, number>();
  const peerIdSet = new Set<string>();

  for (const c of contactRows) {
    if (c.contact_id !== currentUserId) {
      peerIdSet.add(c.contact_id);
      contactTimestampMap.set(c.contact_id, c.created_at);
    }
  }
  for (const id of incomingSenders) {
    if (id && id !== currentUserId) peerIdSet.add(id);
  }
  for (const id of outgoingReceivers) {
    if (id && id !== currentUserId) peerIdSet.add(id);
  }

  const peerIds = Array.from(peerIdSet);
  if (peerIds.length === 0) return [];

  const convIds = peerIds.map((pid) => getConversationId(currentUserId, pid));

  const [peers, latestPerConv, unreadPerSender] = await Promise.all([
    usersCol()
      .find({ id: { $in: peerIds } }, { projection: { _id: 0, password_hash: 0 } })
      .toArray(),
    messagesCol()
      .aggregate<{
        _id: string;
        latestMessageId: string;
        last_payload: string;
        created_at: number;
      }>([
        { $match: { conversation_id: { $in: convIds } } },
        { $sort: { created_at: -1 } },
        {
          $group: {
            _id: '$conversation_id',
            latestMessageId: { $first: '$id' },
            last_payload: { $first: '$encrypted_payload' },
            created_at: { $first: '$created_at' },
          },
        },
      ])
      .toArray(),
    messagesCol()
      .aggregate<{ _id: string; count: number }>([
        {
          $match: {
            receiver_id: currentUserId,
            sender_id: { $in: peerIds },
            message_type: { $ne: 1 },
            delivery_status: { $ne: 'read' },
          },
        },
        { $group: { _id: '$sender_id', count: { $sum: 1 } } },
      ])
      .toArray(),
  ]);

  const latestMap = new Map(latestPerConv.map((m) => [m._id, m]));
  const unreadMap = new Map(unreadPerSender.map((u) => [u._id, u.count]));

  const results = peers.map((u) => {
    const convId = getConversationId(currentUserId, u.id);
    const latest = latestMap.get(convId);
    const latestTs = latest?.created_at ?? contactTimestampMap.get(u.id) ?? u.created_at ?? 0;
    const unread = unreadMap.get(u.id) || 0;

    return {
      conversationId: convId,
      conversation_id: convId,
      otherParticipantId: u.id,
      otherParticipantUsername: u.username,
      otherParticipantDisplayName: u.display_name,
      otherParticipantEmail: u.email,
      id: u.id,
      username: u.username,
      display_name: u.display_name,
      email: u.email,
      latestMessageId: latest?.latestMessageId ?? null,
      latestMessageTimestamp: latestTs,
      last_activity: latestTs,
      last_payload: latest?.last_payload ?? null,
      unreadCount: unread,
      unread_count: unread,
      is_online: isUserOnline(u.id),
    };
  });

  results.sort((a, b) => (b.latestMessageTimestamp || 0) - (a.latestMessageTimestamp || 0));
  return results;
}

app.get('/api/conversations', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const results = await getConversationSummaries(req.user!.id);
    return res.json({ conversations: results });
  } catch (err: any) {
    console.error('[CONVERSATIONS] Fetch error:', err);
    return res.status(500).json({ error: 'Failed to load conversations' });
  }
});

app.get('/api/contacts', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const results = await getConversationSummaries(req.user!.id);
    return res.json({ contacts: results, conversations: results });
  } catch (err: any) {
    console.error('[CONTACTS] Fetch error:', err);
    return res.status(500).json({ error: 'Failed to load contacts' });
  }
});

app.post('/api/contacts/add', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const currentUserId = req.user!.id;
    const { contact_id } = req.body;

    if (!contact_id || contact_id === currentUserId) {
      return res.status(400).json({ error: 'Invalid contact ID' });
    }

    const now = Date.now();
    await Promise.all([
      contactsCol().updateOne(
        { user_id: currentUserId, contact_id },
        { $setOnInsert: { user_id: currentUserId, contact_id, created_at: now } },
        { upsert: true }
      ),
      contactsCol().updateOne(
        { user_id: contact_id, contact_id: currentUserId },
        { $setOnInsert: { user_id: contact_id, contact_id: currentUserId, created_at: now } },
        { upsert: true }
      ),
    ]);

    const contactUser = await usersCol().findOne(
      { id: contact_id },
      { projection: { _id: 0, password_hash: 0 } }
    );

    const convId = getConversationId(currentUserId, contact_id);
    return res.json({
      status: 'ok',
      contact: contactUser
        ? {
            ...contactUser,
            conversationId: convId,
            conversation_id: convId,
            otherParticipantId: contact_id,
            otherParticipantUsername: contactUser.username,
            otherParticipantDisplayName: contactUser.display_name,
            last_activity: now,
            latestMessageTimestamp: now,
            unread_count: 0,
            unreadCount: 0,
            is_online: isUserOnline(contact_id),
          }
        : null,
    });
  } catch (err: any) {
    console.error('[CONTACTS] Add error:', err);
    return res.status(500).json({ error: 'Failed to add contact' });
  }
});

// ----------------------------------------------------
// ENCRYPTED MESSAGING RELAY ROUTES
// ----------------------------------------------------

/**
 * Send an end-to-end encrypted message envelope.
 * Server NEVER receives plaintext.
 */
app.post('/api/messages/send', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const senderId = req.user!.id;
    const { receiver_id, encrypted_payload, message_type } = req.body;

    if (!receiver_id || !encrypted_payload) {
      return res.status(400).json({ error: 'Missing receiver or encrypted envelope payload' });
    }

    const messageId = uuidv4();
    const now = Date.now();
    const typeVal = message_type || 2; // 1 = Handshake, 2 = Regular ratchet
    const conversationId = getConversationId(senderId, receiver_id);

    // Determine delivery status based on receiver online presence
    const online = isUserOnline(receiver_id);
    const initialStatus = online ? 'delivered' : 'queued';

    await messagesCol().insertOne({
      id: messageId,
      conversation_id: conversationId,
      sender_id: senderId,
      receiver_id,
      encrypted_payload,
      protocol_version: 1,
      message_type: typeVal,
      created_at: now,
      delivery_status: initialStatus,
    });

    // Relay in real-time via WebSocket if receiver is online
    if (online) {
      sendToUser(receiver_id, {
        type: 'encrypted_message',
        id: messageId,
        conversation_id: conversationId,
        sender_id: senderId,
        receiver_id,
        encrypted_payload,
        protocol_version: 1,
        message_type: typeVal,
        created_at: now,
        delivery_status: 'delivered',
      });
    }

    // Auto add to contacts bidirectionally
    await Promise.all([
      contactsCol().updateOne(
        { user_id: senderId, contact_id: receiver_id },
        { $setOnInsert: { user_id: senderId, contact_id: receiver_id, created_at: now } },
        { upsert: true }
      ),
      contactsCol().updateOne(
        { user_id: receiver_id, contact_id: senderId },
        { $setOnInsert: { user_id: receiver_id, contact_id: senderId, created_at: now } },
        { upsert: true }
      ),
    ]);

    return res.json({
      status: 'relayed',
      message_id: messageId,
      conversation_id: conversationId,
      delivery_status: initialStatus,
      created_at: now,
    });
  } catch (err: any) {
    console.error('[RELAY] Message send error:', err);
    return res.status(500).json({ error: 'Failed to relay encrypted message' });
  }
});

/**
 * Fetch conversation history of encrypted envelopes between user and peer.
 * Returned envelopes must be decrypted locally by client C engine.
 * Supports incremental sync via ?after=<timestamp>&limit=<number>.
 */
app.get('/api/messages/conversation/:peerId', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const currentUserId = req.user!.id;
    const peerId = req.params.peerId as string;
    const after = parseInt(req.query.after as string) || 0;
    const limit = parseInt(req.query.limit as string) || 200;
    const conversationId = getConversationId(currentUserId, peerId);

    const messages = await messagesCol()
      .find(
        { conversation_id: conversationId, created_at: { $gt: after } },
        { projection: { _id: 0 } }
      )
      .sort({ created_at: 1 })
      .limit(limit)
      .toArray();

    // Mark all incoming as delivered if still queued
    await messagesCol().updateMany(
      { conversation_id: conversationId, receiver_id: currentUserId, delivery_status: 'queued' },
      { $set: { delivery_status: 'delivered' } }
    );

    return res.json({ messages });
  } catch (err: any) {
    console.error('[RELAY] Conversation fetch error:', err);
    return res.status(500).json({ error: 'Failed to fetch conversation messages' });
  }
});

/**
 * Mark messages in a conversation as read.
 */
app.post('/api/messages/read', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const currentUserId = req.user!.id;
    const { peer_id } = req.body;
    if (!peer_id) {
      return res.status(400).json({ error: 'peer_id required' });
    }
    const conversationId = getConversationId(currentUserId, peer_id);

    await messagesCol().updateMany(
      {
        conversation_id: conversationId,
        receiver_id: currentUserId,
        delivery_status: { $ne: 'read' },
      },
      { $set: { delivery_status: 'read' } }
    );

    return res.json({ status: 'ok' });
  } catch (err: any) {
    console.error('[RELAY] Mark read error:', err);
    return res.status(500).json({ error: 'Failed to mark messages as read' });
  }
});

const PORT = process.env.PORT || 3001;

async function start() {
  await initDb();
  setupWebSocket(server);
  server.listen(PORT, () => {
    console.log(`====================================================`);
    console.log(`   SIGNAL UNTRUSTED RELAY SERVER RUNNING            `);
    console.log(`   HTTP API: http://localhost:${PORT}               `);
    console.log(`   WebSocket: ws://localhost:${PORT}/ws            `);
    console.log(`   Database: MongoDB Cloud Atlas                    `);
    console.log(`   Enforces E2EE: ZERO plaintext stored or logged  `);
    console.log(`====================================================`);
  });
}

start().catch((err) => {
  console.error('[SERVER] Fatal startup error:', err);
  process.exit(1);
});
