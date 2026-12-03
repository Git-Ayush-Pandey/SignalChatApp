import './env.js';
import { WebSocketServer, WebSocket } from 'ws';
import http from 'http';
import jwt from 'jsonwebtoken';
import { messagesCol } from './db.js';

if (process.env.NODE_ENV === 'production' && !process.env.JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable must be set in production');
}

export const JWT_SECRET = process.env.JWT_SECRET || 'signal-dev-only-jwt-secret-change-in-env';

interface ClientSocket extends WebSocket {
  userId?: string;
  isAlive?: boolean;
}

const activeSockets = new Map<string, Set<ClientSocket>>();

export function setupWebSocket(server: http.Server) {
  const wss = new WebSocketServer({ server, path: '/ws' });

  wss.on('connection', async (ws: ClientSocket, req) => {
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });

    // Extract token from query: /ws?token=...
    const url = new URL(req.url || '', `http://${req.headers.host}`);
    const token = url.searchParams.get('token');

    if (!token) {
      ws.close(4001, 'Unauthorized: Missing token');
      return;
    }

    let decoded: { id: string; username: string };
    try {
      decoded = jwt.verify(token, JWT_SECRET) as { id: string; username: string };
      ws.userId = decoded.id;
    } catch {
      ws.close(4002, 'Unauthorized: Invalid token');
      return;
    }

    if (!activeSockets.has(decoded.id)) {
      activeSockets.set(decoded.id, new Set());
    }
    activeSockets.get(decoded.id)!.add(ws);

    console.log(`[WS] User connected: ${decoded.username} (${decoded.id})`);

    ws.on('message', (data) => {
      try {
        const msg = JSON.parse(data.toString());
        handleWsMessage(ws, msg).catch((err) => console.error('[WS] Message handler error:', err));
      } catch (err) {
        console.error('[WS] Parse error:', err);
      }
    });

    ws.on('close', () => {
      if (ws.userId && activeSockets.has(ws.userId)) {
        const set = activeSockets.get(ws.userId)!;
        set.delete(ws);
        if (set.size === 0) {
          activeSockets.delete(ws.userId);
          broadcastPresence(ws.userId, false);
          console.log(`[WS] User disconnected: ${ws.userId}`);
        }
      }
    });

    // Broadcast user online status & flush queued offline messages
    broadcastPresence(decoded.id, true);
    await flushOfflineMessages(decoded.id, ws);
  });

  // Keep-alive heartbeat interval
  const heartbeatInterval = setInterval(() => {
    wss.clients.forEach((client: ClientSocket) => {
      if (!client.isAlive) return client.terminate();
      client.isAlive = false;
      client.ping();
    });
  }, 30000);

  wss.on('close', () => {
    clearInterval(heartbeatInterval);
  });
}

async function handleWsMessage(ws: ClientSocket, msg: any) {
  if (msg.type === 'message_delivered' && msg.message_id) {
    await messagesCol().updateOne(
      { id: msg.message_id },
      { $set: { delivery_status: 'delivered' } }
    );

    // Notify original sender
    if (msg.sender_id) {
      sendToUser(msg.sender_id, {
        type: 'message_status_update',
        message_id: msg.message_id,
        status: 'delivered'
      });
    }
  }
}

export function isUserOnline(userId: string): boolean {
  return activeSockets.has(userId) && activeSockets.get(userId)!.size > 0;
}

export function sendToUser(userId: string, payload: any): boolean {
  const sockets = activeSockets.get(userId);
  if (!sockets || sockets.size === 0) return false;

  const data = JSON.stringify(payload);
  for (const sock of sockets) {
    if (sock.readyState === WebSocket.OPEN) {
      sock.send(data);
    }
  }
  return true;
}

function broadcastPresence(userId: string, online: boolean) {
  const payload = JSON.stringify({
    type: 'presence_update',
    user_id: userId,
    online
  });

  for (const set of activeSockets.values()) {
    for (const sock of set) {
      if (sock.readyState === WebSocket.OPEN) {
        sock.send(payload);
      }
    }
  }
}

async function flushOfflineMessages(userId: string, ws: WebSocket) {
  const rows = await messagesCol()
    .find({ receiver_id: userId, delivery_status: 'queued' })
    .sort({ created_at: 1 })
    .toArray();

  if (rows.length > 0) {
    console.log(`[WS] Delivering ${rows.length} queued offline messages to ${userId}`);
    const deliveredIds: string[] = [];
    for (const r of rows) {
      if (ws.readyState !== WebSocket.OPEN) break;
      ws.send(JSON.stringify({
        type: 'encrypted_message',
        id: r.id,
        sender_id: r.sender_id,
        receiver_id: r.receiver_id,
        encrypted_payload: r.encrypted_payload,
        protocol_version: r.protocol_version,
        message_type: r.message_type,
        created_at: r.created_at,
        delivery_status: 'delivered'
      }));
      deliveredIds.push(r.id);
    }

    if (deliveredIds.length > 0) {
      await messagesCol().updateMany(
        { id: { $in: deliveredIds } },
        { $set: { delivery_status: 'delivered' } }
      );
    }
  }
}
