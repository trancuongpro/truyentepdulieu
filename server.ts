import express from 'express';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer, WebSocket } from 'ws';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

interface FileMetadata {
  name: string;
  size: number;
  mimeType: string;
}

interface SessionRoom {
  sessionId: string;
  token: string;
  senderWs: WebSocket;
  senderDeviceName: string;
  fileInfo: FileMetadata;
  receivers: Map<string, { ws: WebSocket; deviceName: string }>;
  createdAt: number;
}

interface ExtendedWebSocket extends WebSocket {
  isAlive?: boolean;
  role?: 'sender' | 'receiver';
  sessionId?: string;
  peerId?: string;
}

const PORT = Number(process.env.PORT) || 3000;
const sessions = new Map<string, SessionRoom>();

function safeSend(ws: WebSocket | undefined, payload: unknown): void {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  ws.send(JSON.stringify(payload));
}

function generatePeerId(): string {
  return `peer_${Math.random().toString(36).slice(2, 10)}`;
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', mode: 'localshare-p2p-and-tunnel' });
  });

  const httpServer = http.createServer(app);
  const wss = new WebSocketServer({
    server: httpServer,
    path: '/ws',
    maxPayload: 2 * 1024 * 1024, // 2MB max for high-speed binary 4G/5G tunnel frames
  });

  wss.on('connection', (rawWs: WebSocket) => {
    const ws = rawWs as ExtendedWebSocket;
    ws.isAlive = true;

    ws.on('pong', () => {
      ws.isAlive = true;
    });

    ws.on('message', (rawData, isBinary) => {
      // Zero-copy binary frame forwarding for 4G/5G NAT-blocked devices
      // Frame format: [1B targetPeerIdLen][targetPeerId UTF-8][raw chunk payload]
      if (isBinary) {
        if (!ws.sessionId || ws.role !== 'sender') return;
        const room = sessions.get(ws.sessionId);
        if (!room) return;

        const buf = Buffer.isBuffer(rawData)
          ? rawData
          : Array.isArray(rawData)
          ? Buffer.concat(rawData)
          : Buffer.from(rawData as ArrayBuffer);

        if (buf.length < 2) return;
        const idLen = buf[0];
        if (buf.length < 1 + idLen) return;
        const targetPeerId = buf.subarray(1, 1 + idLen).toString('utf8');
        const payload = buf.subarray(1 + idLen);

        const receiver = room.receivers.get(targetPeerId);
        if (receiver && receiver.ws.readyState === WebSocket.OPEN) {
          receiver.ws.send(payload, { binary: true });
        }
        return;
      }

      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(rawData.toString());
      } catch {
        safeSend(ws, { type: 'error', code: 'BAD_JSON', message: 'Dữ liệu tín hiệu không hợp lệ.' });
        return;
      }

      const msgType = typeof msg.type === 'string' ? msg.type : '';

      if (msgType === 'ping') {
        safeSend(ws, { type: 'pong' });
        return;
      }

      if (msgType === 'register-session') {
        const sessionId = typeof msg.sessionId === 'string' ? msg.sessionId.trim() : '';
        const token = typeof msg.token === 'string' ? msg.token.trim() : '';
        const deviceName = typeof msg.deviceName === 'string' ? msg.deviceName.slice(0, 64) : 'Thiết bị gửi';
        const fileInfo = msg.fileInfo as FileMetadata | undefined;

        if (!sessionId || !token || !fileInfo || typeof fileInfo.name !== 'string' || typeof fileInfo.size !== 'number') {
          safeSend(ws, { type: 'error', code: 'INVALID_SESSION', message: 'Thông tin phiên LocalShare không hợp lệ.' });
          return;
        }

        if (ws.sessionId && ws.role === 'sender') {
          const oldRoom = sessions.get(ws.sessionId);
          if (oldRoom && oldRoom.senderWs === ws) {
            for (const receiver of oldRoom.receivers.values()) {
              safeSend(receiver.ws, { type: 'session-closed', reason: 'Người gửi đã tạo phiên mới.' });
            }
            sessions.delete(ws.sessionId);
          }
        }

        const room: SessionRoom = {
          sessionId,
          token,
          senderWs: ws,
          senderDeviceName: deviceName,
          fileInfo: {
            name: fileInfo.name.slice(0, 255),
            size: fileInfo.size,
            mimeType: typeof fileInfo.mimeType === 'string' ? fileInfo.mimeType.slice(0, 128) : 'application/octet-stream',
          },
          receivers: new Map(),
          createdAt: Date.now(),
        };

        sessions.set(sessionId, room);
        ws.role = 'sender';
        ws.sessionId = sessionId;
        ws.peerId = 'sender';

        safeSend(ws, { type: 'session-registered', sessionId });
        return;
      }

      if (msgType === 'join-session') {
        const sessionId = typeof msg.sessionId === 'string' ? msg.sessionId.trim() : '';
        const token = typeof msg.token === 'string' ? msg.token.trim() : '';
        const deviceName = typeof msg.deviceName === 'string' ? msg.deviceName.slice(0, 64) : 'Thiết bị nhận';

        const room = sessions.get(sessionId);
        if (!room) {
          safeSend(ws, {
            type: 'error',
            code: 'SESSION_NOT_FOUND',
            message: 'Mã QR không tồn tại hoặc phiên truyền tệp đã đóng.',
          });
          return;
        }

        if (room.token !== token) {
          safeSend(ws, {
            type: 'error',
            code: 'INVALID_TOKEN',
            message: 'Mã xác thực LocalShare không khớp.',
          });
          return;
        }

        if (room.senderWs.readyState !== WebSocket.OPEN) {
          sessions.delete(sessionId);
          safeSend(ws, {
            type: 'error',
            code: 'SENDER_OFFLINE',
            message: 'Thiết bị gửi hiện đã ngắt kết nối.',
          });
          return;
        }

        const peerId = generatePeerId();
        ws.role = 'receiver';
        ws.sessionId = sessionId;
        ws.peerId = peerId;
        room.receivers.set(peerId, { ws, deviceName });

        safeSend(ws, {
          type: 'session-joined',
          sessionId,
          peerId,
          senderDeviceName: room.senderDeviceName,
          fileInfo: room.fileInfo,
        });

        safeSend(room.senderWs, {
          type: 'peer-joined',
          sessionId,
          peerId,
          deviceName,
        });
        return;
      }

      if (msgType === 'signal' || msgType === 'tunnel-ctrl') {
        const sessionId = typeof msg.sessionId === 'string' ? msg.sessionId : ws.sessionId;
        if (!sessionId) return;
        const room = sessions.get(sessionId);
        if (!room) return;

        const targetPeerId = typeof msg.targetPeerId === 'string' ? msg.targetPeerId : '';
        const payloadKey = msgType === 'signal' ? 'signal' : 'ctrl';
        const payloadVal = msg[payloadKey];

        if (ws.role === 'sender') {
          const receiver = room.receivers.get(targetPeerId);
          if (receiver) {
            safeSend(receiver.ws, {
              type: msgType,
              sessionId,
              fromPeerId: 'sender',
              [payloadKey]: payloadVal,
            });
          }
        } else if (ws.role === 'receiver' && ws.peerId) {
          safeSend(room.senderWs, {
            type: msgType,
            sessionId,
            fromPeerId: ws.peerId,
            [payloadKey]: payloadVal,
          });
        }
        return;
      }

      if (msgType === 'unregister-session') {
        if (ws.sessionId && ws.role === 'sender') {
          const room = sessions.get(ws.sessionId);
          if (room && room.senderWs === ws) {
            for (const receiver of room.receivers.values()) {
              safeSend(receiver.ws, { type: 'session-closed', reason: 'Người gửi đã dừng chia sẻ.' });
            }
            sessions.delete(ws.sessionId);
          }
        }
      }
    });

    ws.on('close', () => {
      if (!ws.sessionId) return;
      const room = sessions.get(ws.sessionId);
      if (!room) return;

      if (ws.role === 'sender' && room.senderWs === ws) {
        for (const receiver of room.receivers.values()) {
          safeSend(receiver.ws, { type: 'session-closed', reason: 'Thiết bị gửi đã đóng kết nối.' });
        }
        sessions.delete(ws.sessionId);
      } else if (ws.role === 'receiver' && ws.peerId) {
        room.receivers.delete(ws.peerId);
        safeSend(room.senderWs, {
          type: 'peer-left',
          sessionId: ws.sessionId,
          peerId: ws.peerId,
        });
      }
    });
  });

  const heartbeatInterval = setInterval(() => {
    for (const [id, room] of sessions.entries()) {
      if (room.senderWs.readyState !== WebSocket.OPEN) {
        for (const receiver of room.receivers.values()) {
          safeSend(receiver.ws, { type: 'session-closed', reason: 'Thiết bị gửi đã đóng kết nối.' });
        }
        sessions.delete(id);
      }
    }

    wss.clients.forEach((client) => {
      const extClient = client as ExtendedWebSocket;
      if (extClient.isAlive === false) {
        extClient.terminate();
        return;
      }
      extClient.isAlive = false;
      extClient.ping();
    });
  }, 25000);

  wss.on('close', () => {
    clearInterval(heartbeatInterval);
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`LocalShare P2P Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
