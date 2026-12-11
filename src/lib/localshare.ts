import Peer, { type DataConnection } from 'peerjs';
import { MqttWsClient, PUBLIC_MQTT_BROKERS, TURBO_MQTT_BROKER } from './mqttWs';

export interface FileMetadata {
  name: string;
  size: number;
  mimeType: string;
}

export interface LocalShareQRPayload {
  sessionId: string;
  token: string;
}

export type PeerTransferStatus =
  | 'waiting'
  | 'handshaking'
  | 'p2p-ready'
  | 'transferring'
  | 'completed'
  | 'error';

export type TransportMode = 'webrtc-p2p' | 'aircat-p2p' | 'ws-tunnel' | 'wss-tunnel';

export interface PeerProgressState {
  peerId: string;
  deviceName: string;
  status: PeerTransferStatus;
  transportMode: TransportMode;
  bytesTransferred: number;
  totalBytes: number;
  speedBps: number;
  message?: string;
}

export interface ReceivedFileResult {
  name: string;
  size: number;
  mimeType: string;
  blob: Blob;
  downloadUrl: string;
  senderDeviceName: string;
  transportMode: TransportMode;
}

const RTC_CONFIG: RTCConfiguration = {
  iceServers: [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun2.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:global.stun.twilio.com:3478' },
  ],
  iceCandidatePoolSize: 4,
  bundlePolicy: 'max-bundle',
  rtcpMuxPolicy: 'require',
};

// High-throughput WebRTC DataChannel pipeline constants
const READ_BLOCK_SIZE = 2 * 1024 * 1024; // 2 MB super-block read-ahead from File
const DEFAULT_WEBRTC_CHUNK = 128 * 1024; // 128 KB SCTP chunks (clamped safely to peer maxMessageSize)
const MAX_RTC_BUFFERED = 8 * 1024 * 1024; // 8 MB in-flight buffer
const LOW_RTC_BUFFERED = 2 * 1024 * 1024; // 2 MB low-water mark

// High-speed dedicated WebSocket binary tunnel (when Node server /ws is available)
const WS_TUNNEL_CHUNK = 256 * 1024; // 256 KB binary frames
const MAX_WS_BUFFERED = 8 * 1024 * 1024;

// Turbo multi-lane sliding-window encrypted MQTT-WSS tunnel (GitHub Pages / 4G-to-4G fallback)
const TURBO_TUNNEL_LANES = 4; // 4 parallel HiveMQ WSS pipes (~1.5+ MB/s sustained)
const WSS_TUNNEL_CHUNK = 48 * 1024; // 48 KB AES-GCM chunks
const WSS_WINDOW_CHUNKS = 36; // ~1.7 MB continuous sliding window without stop-and-wait stall
const WSS_LANE_MAX_BUFFERED = 512 * 1024; // 512 KB backpressure limit per socket
const UI_REPORT_INTERVAL_MS = 110;

const WEBRTC_HANDSHAKE_TIMEOUT_MS = 4200;
const WEBRTC_CHECKING_GRACE_MS = 2400;

export function detectDeviceLabel(): string {
  if (typeof navigator === 'undefined') return 'Thiết bị';
  const ua = navigator.userAgent || '';
  if (/iPhone/i.test(ua)) return 'iPhone (iOS)';
  if (/iPad/i.test(ua)) return 'iPad (iPadOS)';
  if (/Android/i.test(ua)) return 'Android';
  if (/Mac/i.test(ua)) return 'macOS';
  if (/Windows/i.test(ua)) return 'PC Windows';
  if (/Linux/i.test(ua)) return 'PC Linux';
  return 'Trình duyệt Web';
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, i);
  return `${value >= 100 || i === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[i]}`;
}

export function generateSessionCredentials(): LocalShareQRPayload {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let sessionId = 'LS';
  for (let i = 0; i < 6; i++) {
    sessionId += chars[Math.floor(Math.random() * chars.length)];
  }
  const tokenBytes = new Uint8Array(8);
  crypto.getRandomValues(tokenBytes);
  const token = Array.from(tokenBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return { sessionId, token };
}

export function buildLocalShareUrl(payload: LocalShareQRPayload): string {
  const url = new URL(window.location.origin + window.location.pathname);
  url.searchParams.set('ls', payload.sessionId);
  url.searchParams.set('t', payload.token);
  return url.toString();
}

export function parseLocalShareQR(rawText: string): LocalShareQRPayload | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;

  try {
    const parsedUrl = new URL(trimmed);
    const ls = parsedUrl.searchParams.get('ls');
    const t = parsedUrl.searchParams.get('t');
    if (ls && t && ls.length >= 4 && t.length >= 6) {
      return { sessionId: ls.trim(), token: t.trim() };
    }
  } catch {
    // Not a URL
  }

  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (typeof parsed.ls === 'string' && typeof parsed.t === 'string') {
      return { sessionId: parsed.ls.trim(), token: parsed.t.trim() };
    }
    if (typeof parsed.sessionId === 'string' && typeof parsed.token === 'string') {
      return { sessionId: parsed.sessionId.trim(), token: parsed.token.trim() };
    }
  } catch {
    // Not JSON
  }

  return null;
}

export function triggerFileDownload(blob: Blob, fileName: string): string {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  link.rel = 'noopener noreferrer';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  return url;
}

function topicRoot(payload: LocalShareQRPayload): string {
  return `truyentep/v2/${payload.sessionId}/${payload.token.slice(0, 8)}`;
}

async function deriveAesKey(payload: LocalShareQRPayload): Promise<CryptoKey | null> {
  if (typeof crypto === 'undefined' || !crypto.subtle) return null;
  try {
    const raw = new TextEncoder().encode(`${payload.sessionId}:${payload.token}`);
    const digest = await crypto.subtle.digest('SHA-256', raw);
    return await crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, [
      'encrypt',
      'decrypt',
    ]);
  } catch {
    return null;
  }
}

function xorTransform(data: Uint8Array, secret: string, seq: number): Uint8Array {
  const keyBytes = new TextEncoder().encode(secret);
  const out = new Uint8Array(data.length);
  const salt = (seq * 2654435761) & 0xff;
  for (let i = 0; i < data.length; i++) {
    out[i] = data[i] ^ keyBytes[i % keyBytes.length] ^ ((salt + i) & 0xff);
  }
  return out;
}

async function packEncryptedTunnelFrame(
  seq: number,
  plain: Uint8Array,
  aesKey: CryptoKey | null,
  fallbackSecret: string
): Promise<Uint8Array> {
  if (aesKey && typeof crypto !== 'undefined' && crypto.subtle) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plainCopy = new Uint8Array(plain.byteLength);
    plainCopy.set(plain);
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plainCopy.buffer);
    const cipherBytes = new Uint8Array(cipherBuf);
    const out = new Uint8Array(5 + 12 + cipherBytes.length);
    const view = new DataView(out.buffer);
    view.setUint32(0, seq, false);
    out[4] = 1;
    out.set(iv, 5);
    out.set(cipherBytes, 17);
    return out;
  }

  const transformed = xorTransform(plain, fallbackSecret, seq);
  const out = new Uint8Array(5 + transformed.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, seq, false);
  out[4] = 0;
  out.set(transformed, 5);
  return out;
}

async function unpackEncryptedTunnelFrame(
  frame: Uint8Array,
  aesKey: CryptoKey | null,
  fallbackSecret: string
): Promise<{ seq: number; data: ArrayBuffer } | null> {
  if (frame.length < 5) return null;
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const seq = view.getUint32(0, false);
  const mode = frame[4];

  if (mode === 1 && aesKey && typeof crypto !== 'undefined' && crypto.subtle) {
    if (frame.length < 17) return null;
    const iv = new Uint8Array(12);
    iv.set(frame.subarray(5, 17));
    const cipher = new Uint8Array(frame.length - 17);
    cipher.set(frame.subarray(17));
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipher.buffer);
    return { seq, data: plainBuf };
  }

  if (mode === 0) {
    const plain = xorTransform(frame.subarray(5), fallbackSecret, seq);
    return { seq, data: plain.buffer as ArrayBuffer };
  }

  return null;
}

function isAlreadyCompressedFile(file: File): boolean {
  const type = (file.type || '').toLowerCase();
  if (
    type.startsWith('image/') ||
    type.startsWith('video/') ||
    type.startsWith('audio/')
  ) {
    // SVG & BMP still compress well
    if (!type.includes('svg') && !type.includes('bmp')) return true;
  }
  return /\.(zip|rar|7z|gz|bz2|xz|zst|apk|ipa|mp4|mkv|mov|avi|webm|mp3|aac|flac|ogg|jpg|jpeg|png|webp|heic|avif)$/i.test(
    file.name
  );
}

async function prepareTunnelPayload(file: File): Promise<{ blob: Blob; compressed: boolean }> {
  if (
    typeof CompressionStream === 'undefined' ||
    file.size < 4096 ||
    file.size > 25 * 1024 * 1024 ||
    isAlreadyCompressedFile(file)
  ) {
    return { blob: file, compressed: false };
  }

  try {
    const stream = file.stream().pipeThrough(new CompressionStream('gzip'));
    const compressedBlob = await new Response(stream).blob();
    if (compressedBlob.size > 0 && compressedBlob.size < file.size * 0.88) {
      return { blob: compressedBlob, compressed: true };
    }
  } catch {
    // Fallback to raw file if CompressionStream fails on device
  }
  return { blob: file, compressed: false };
}

async function restoreTunnelBlob(
  chunks: ArrayBuffer[],
  compressed: boolean,
  mimeType: string
): Promise<Blob> {
  const rawBlob = new Blob(chunks, { type: mimeType });
  if (!compressed || typeof DecompressionStream === 'undefined') {
    return rawBlob;
  }
  try {
    const stream = rawBlob.stream().pipeThrough(new DecompressionStream('gzip'));
    const restored = await new Response(stream).blob();
    return new Blob([restored], { type: mimeType });
  } catch {
    return rawBlob;
  }
}

async function checkLocalWsAvailable(): Promise<boolean> {
  if (typeof window !== 'undefined' && window.location.hostname.endsWith('.github.io')) {
    return false;
  }
  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 3000);
    const res = await fetch('./api/health', { cache: 'no-store', signal: controller.signal });
    window.clearTimeout(timer);
    if (!res.ok) return false;
    const ct = res.headers.get('content-type') || '';
    return ct.includes('application/json');
  } catch {
    return false;
  }
}

function getRelativeWebSocketUrl(): string {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const baseUrl = new URL('./ws', window.location.href);
  return `${protocol}//${baseUrl.host}${baseUrl.pathname}`;
}

function getOptimalWebRtcChunkSize(pc: RTCPeerConnection | null): number {
  const maxMsg = pc?.sctp?.maxMessageSize;
  if (typeof maxMsg === 'number' && maxMsg > 16384) {
    return Math.min(DEFAULT_WEBRTC_CHUNK, Math.floor((maxMsg - 1024) / 1024) * 1024);
  }
  return 32 * 1024;
}

async function waitForDcBuffer(dc: RTCDataChannel): Promise<void> {
  if (dc.bufferedAmount <= MAX_RTC_BUFFERED || dc.readyState !== 'open') return;
  await new Promise<void>((resolve) => {
    const done = () => {
      dc.removeEventListener('bufferedamountlow', done);
      window.clearTimeout(timer);
      resolve();
    };
    dc.addEventListener('bufferedamountlow', done);
    const timer = window.setTimeout(done, 8);
  });
}

async function waitForWsBuffer(ws: WebSocket): Promise<void> {
  while (ws.bufferedAmount > MAX_WS_BUFFERED && ws.readyState === WebSocket.OPEN) {
    await new Promise((r) => setTimeout(r, 8));
  }
}

interface WakeLockSentinelLike {
  release: () => Promise<void>;
}

async function acquireScreenWakeLock(): Promise<WakeLockSentinelLike | null> {
  try {
    const nav = navigator as Navigator & {
      wakeLock?: { request: (type: 'screen') => Promise<WakeLockSentinelLike> };
    };
    if (nav?.wakeLock?.request) {
      return await nav.wakeLock.request('screen');
    }
  } catch {
    // Unsupported or background tab; ignore gracefully
  }
  return null;
}

async function releaseScreenWakeLock(lock: WakeLockSentinelLike | null): Promise<void> {
  if (!lock) return;
  try {
    await lock.release();
  } catch {
    // ignore
  }
}

function getAirCatPeerId(payload: LocalShareQRPayload): string {
  return `aircat_${payload.sessionId}_${payload.token.slice(0, 6)}`;
}

interface SenderPeerSession {
  peerId: string;
  deviceName: string;
  channelType: 'local-ws' | 'mqtt' | 'aircat';
  mqttClient?: MqttWsClient;
  localWs?: WebSocket;
  aircatConn?: DataConnection;
  pc: RTCPeerConnection | null;
  dc: RTCDataChannel | null;
  pendingCandidates: RTCIceCandidateInit[];
  remoteDescSet: boolean;
  lastOffer?: RTCSessionDescriptionInit;
  transferStarted: boolean;
  turboLanesReady?: boolean;
  fallbackTimer: number | null;
  ackWaiter: ((ack: { ackedUpTo?: number; missing?: number[] }) => void) | null;
}

export interface SenderCallbacks {
  onRegistered: (sessionId: string) => void;
  onPeerUpdate: (peers: PeerProgressState[]) => void;
  onError: (message: string) => void;
}

/**
 * Triple-plane persistent Sender:
 * Simultaneously registers on:
 * 1) Same-origin /ws (Node binary tunnel + WebRTC signaling over port 443)
 * 2) Global MQTT-WSS brokers (EMQX + HiveMQ encrypted tunnel + WebRTC signaling)
 * 3) AirCat P2P (PeerJS 0.peerjs.com over port 443 for zero-server direct WebRTC)
 * Never expires QR sessions unless page reloads/closes or close() is called.
 */
export class LocalShareSender {
  private mqttClients: MqttWsClient[] = [];
  private aircatPeer: Peer | null = null;
  private aircatRetryTimer: number | null = null;
  private localWs: WebSocket | null = null;
  private localWsPingTimer: number | null = null;
  private localWsReconnectTimer: number | null = null;
  private hasLocalWsEndpoint = false;
  private registeredNotified = false;
  private peerSessions = new Map<string, SenderPeerSession>();
  private peerStates = new Map<string, PeerProgressState>();
  private aesKeyPromise: Promise<CryptoKey | null>;
  private file: File;
  private credentials: LocalShareQRPayload;
  private callbacks: SenderCallbacks;
  private closed = false;
  private activeTransfers = 0;
  private wakeLock: WakeLockSentinelLike | null = null;
  private wakeListener = () => this.handleWakeUp();

  constructor(file: File, credentials: LocalShareQRPayload, callbacks: SenderCallbacks) {
    this.file = file;
    this.credentials = credentials;
    this.callbacks = callbacks;
    this.aesKeyPromise = deriveAesKey(credentials);
  }

  private enterTurboPriority(): void {
    this.activeTransfers += 1;
    if (this.activeTransfers === 1) {
      for (const client of this.mqttClients) {
        client.setPingPaused(true);
      }
      if (!this.wakeLock) {
        void acquireScreenWakeLock().then((lock) => {
          if (this.closed || this.activeTransfers === 0) {
            void releaseScreenWakeLock(lock);
          } else {
            this.wakeLock = lock;
          }
        });
      }
    }
  }

  private exitTurboPriority(): void {
    this.activeTransfers = Math.max(0, this.activeTransfers - 1);
    if (this.activeTransfers === 0) {
      for (const client of this.mqttClients) {
        client.setPingPaused(false);
      }
      const lock = this.wakeLock;
      this.wakeLock = null;
      void releaseScreenWakeLock(lock);
    }
  }

  start(): void {
    // Plane 1: Multi-broker global MQTT-WSS listeners
    this.startMqttBrokers();

    // Plane 2: AirCat P2P (PeerJS Cloud WSS port 443) in parallel
    this.startAirCat();

    // Listen for mobile unlock / tab return / network switch to keep session alive forever
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this.wakeListener);
    }
    if (typeof window !== 'undefined') {
      window.addEventListener('online', this.wakeListener);
    }

    // Plane 3: Same-origin /ws for ultra-fast binary tunnel when hosted on Node/Cloud Run
    void this.initLocalWsIfAvailable();
  }

  private markRegistered(): void {
    if (!this.registeredNotified && !this.closed) {
      this.registeredNotified = true;
      this.callbacks.onRegistered(this.credentials.sessionId);
    }
  }

  private handleWakeUp(): void {
    if (this.closed) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;

    for (const client of this.mqttClients) {
      client.ensureAlive();
    }

    if (this.aircatPeer) {
      if (this.aircatPeer.destroyed) {
        this.startAirCat();
      } else if (this.aircatPeer.disconnected) {
        try {
          this.aircatPeer.reconnect();
        } catch {
          // ignore
        }
      }
    }

    if (this.hasLocalWsEndpoint) {
      if (!this.localWs || this.localWs.readyState === WebSocket.CLOSED) {
        this.connectLocalWs();
      } else if (this.localWs.readyState === WebSocket.OPEN) {
        try {
          this.localWs.send(JSON.stringify({ type: 'ping' }));
        } catch {
          // ignore
        }
      }
    }
  }

  private async initLocalWsIfAvailable(): Promise<void> {
    const available = await checkLocalWsAvailable();
    if (this.closed || !available) return;
    this.hasLocalWsEndpoint = true;
    this.connectLocalWs();
  }

  private connectLocalWs(): void {
    if (this.closed || !this.hasLocalWsEndpoint) return;
    if (this.localWs && (this.localWs.readyState === WebSocket.OPEN || this.localWs.readyState === WebSocket.CONNECTING)) {
      return;
    }

    let ws: WebSocket;
    try {
      ws = new WebSocket(getRelativeWebSocketUrl());
    } catch {
      return;
    }
    ws.binaryType = 'arraybuffer';
    this.localWs = ws;

    ws.onopen = () => {
      if (this.closed) {
        ws.close();
        return;
      }
      ws.send(
        JSON.stringify({
          type: 'register-session',
          sessionId: this.credentials.sessionId,
          token: this.credentials.token,
          deviceName: detectDeviceLabel(),
          fileInfo: {
            name: this.file.name,
            size: this.file.size,
            mimeType: this.file.type || 'application/octet-stream',
          },
        })
      );

      if (this.localWsPingTimer) window.clearInterval(this.localWsPingTimer);
      this.localWsPingTimer = window.setInterval(() => {
        if (ws.readyState === WebSocket.OPEN && !this.closed) {
          ws.send(JSON.stringify({ type: 'ping' }));
        }
      }, 20000);
    };

    ws.onmessage = async (event) => {
      if (this.closed || typeof event.data !== 'string') return;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }

      const type = String(msg.type || '');
      if (type === 'pong') return;
      if (type === 'session-registered') {
        this.markRegistered();
        return;
      }

      if (type === 'peer-joined') {
        const peerId = String(msg.peerId || '');
        const deviceName = String(msg.deviceName || 'Thiết bị nhận');
        await this.startWebRtcOverLocalWs(ws, peerId, deviceName);
        return;
      }

      if (type === 'signal') {
        const fromPeerId = String(msg.fromPeerId || '');
        const session = this.peerSessions.get(fromPeerId);
        const signal = msg.signal as
          | { sdp?: RTCSessionDescriptionInit; candidate?: RTCIceCandidateInit }
          | undefined;
        if (!session?.pc || !signal) return;
        try {
          if (signal.sdp) {
            await session.pc.setRemoteDescription(new RTCSessionDescription(signal.sdp));
            session.remoteDescSet = true;
            for (const c of session.pendingCandidates) {
              await session.pc.addIceCandidate(new RTCIceCandidate(c));
            }
            session.pendingCandidates = [];
          }
          if (signal.candidate) {
            if (session.remoteDescSet) {
              await session.pc.addIceCandidate(new RTCIceCandidate(signal.candidate));
            } else {
              session.pendingCandidates.push(signal.candidate);
            }
          }
        } catch {
          // Ignore if already fallen back to binary tunnel
        }
        return;
      }

      if (type === 'tunnel-ctrl') {
        const fromPeerId = String(msg.fromPeerId || '');
        const ctrl = msg.ctrl as { kind?: string } | undefined;
        if (ctrl?.kind === 'transfer-ack') {
          this.updatePeerState(fromPeerId, {
            status: 'completed',
            bytesTransferred: this.file.size,
            message: 'Đã Gửi Xong',
          });
        }
        return;
      }

      if (type === 'error') {
        this.callbacks.onError(String(msg.message || 'Lỗi kết nối LocalShare.'));
      }
    };

    ws.onclose = () => {
      if (this.localWsPingTimer) {
        window.clearInterval(this.localWsPingTimer);
        this.localWsPingTimer = null;
      }
      if (!this.closed && this.hasLocalWsEndpoint) {
        if (this.localWsReconnectTimer) window.clearTimeout(this.localWsReconnectTimer);
        this.localWsReconnectTimer = window.setTimeout(() => {
          this.connectLocalWs();
        }, 1500);
      }
    };

    ws.onerror = () => {
      // onclose handles reconnect; MQTT-WSS brokers remain active in parallel
    };
  }

  private startMqttBrokers(): void {
    const root = topicRoot(this.credentials);

    PUBLIC_MQTT_BROKERS.forEach((brokerUrl, idx) => {
      const client = new MqttWsClient(`snd${idx}_${this.credentials.sessionId}`, [brokerUrl]);
      client.subscribe(`${root}/ctrl/to-sender`);

      client.onConnected = () => {
        if (!this.closed) {
          this.markRegistered();
        }
      };

      client.onMessage = (topic, payloadBytes) => {
        if (this.closed || topic !== `${root}/ctrl/to-sender`) return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(new TextDecoder().decode(payloadBytes));
        } catch {
          return;
        }
        void this.handleMqttControlMessage(client, msg);
      };

      this.mqttClients.push(client);
      client.connect();
    });
  }

  private async startWebRtcOverLocalWs(
    ws: WebSocket,
    peerId: string,
    deviceName: string
  ): Promise<void> {
    const pc = new RTCPeerConnection(RTC_CONFIG);
    const dc = pc.createDataChannel('localshare-p2p', { ordered: true });
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = LOW_RTC_BUFFERED;

    const session: SenderPeerSession = {
      peerId,
      deviceName,
      channelType: 'local-ws',
      localWs: ws,
      pc,
      dc,
      pendingCandidates: [],
      remoteDescSet: false,
      transferStarted: false,
      fallbackTimer: null,
      ackWaiter: null,
    };
    this.peerSessions.set(peerId, session);

    this.peerStates.set(peerId, {
      peerId,
      deviceName,
      status: 'handshaking',
      transportMode: 'webrtc-p2p',
      bytesTransferred: 0,
      totalBytes: this.file.size,
      speedBps: 0,
      message: 'Đang bắt tay LocalShare P2P...',
    });
    this.callbacks.onPeerUpdate(Array.from(this.peerStates.values()));

    pc.onicecandidate = (ev) => {
      if (ev.candidate && ws.readyState === WebSocket.OPEN && !this.closed) {
        ws.send(
          JSON.stringify({
            type: 'signal',
            sessionId: this.credentials.sessionId,
            targetPeerId: peerId,
            signal: { candidate: ev.candidate.toJSON() },
          })
        );
      }
    };

    pc.oniceconnectionstatechange = () => {
      if (
        (pc.iceConnectionState === 'failed' || pc.iceConnectionState === 'disconnected') &&
        !session.transferStarted &&
        !this.closed
      ) {
        void this.startLocalWsBinaryTunnel(ws, session);
      }
    };

    session.fallbackTimer = window.setTimeout(() => {
      if (!session.transferStarted && !this.closed && dc.readyState !== 'open') {
        void this.startLocalWsBinaryTunnel(ws, session);
      }
    }, WEBRTC_HANDSHAKE_TIMEOUT_MS);

    dc.onopen = () => {
      if (session.fallbackTimer) {
        window.clearTimeout(session.fallbackTimer);
        session.fallbackTimer = null;
      }
      if (!session.transferStarted && !this.closed) {
        session.transferStarted = true;
        this.updatePeerState(peerId, {
          status: 'p2p-ready',
          transportMode: 'webrtc-p2p',
          message: 'Đã bắt tay P2P trực tiếp — truyền tốc độ tối đa...',
        });
        void this.streamOverWebRTC(session, dc);
      }
    };

    dc.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        try {
          const ack = JSON.parse(ev.data) as { type?: string };
          if (ack.type === 'transfer-ack') {
            this.updatePeerState(peerId, {
              status: 'completed',
              bytesTransferred: this.file.size,
              message: 'Đã Gửi Xong',
            });
          }
        } catch {
          // ignore
        }
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    session.lastOffer = offer;
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(
        JSON.stringify({
          type: 'signal',
          sessionId: this.credentials.sessionId,
          targetPeerId: peerId,
          signal: { sdp: offer },
        })
      );
    }
  }

  private async startLocalWsBinaryTunnel(
    ws: WebSocket,
    session: SenderPeerSession
  ): Promise<void> {
    if (session.transferStarted || this.closed || ws.readyState !== WebSocket.OPEN) return;
    session.transferStarted = true;

    if (session.fallbackTimer) {
      window.clearTimeout(session.fallbackTimer);
      session.fallbackTimer = null;
    }

    try {
      session.pc?.close();
    } catch {
      // ignore
    }
    session.pc = null;
    session.dc = null;

    const totalBytes = this.file.size;
    const totalChunks = Math.ceil(totalBytes / WS_TUNNEL_CHUNK);

    this.updatePeerState(session.peerId, {
      status: 'transferring',
      transportMode: 'ws-tunnel',
      bytesTransferred: 0,
      speedBps: 0,
      message: 'Đang truyền qua đường hầm tốc độ cao (Wi-Fi/4G/5G)...',
    });

    ws.send(
      JSON.stringify({
        type: 'tunnel-ctrl',
        sessionId: this.credentials.sessionId,
        targetPeerId: session.peerId,
        ctrl: {
          kind: 'tunnel-meta',
          name: this.file.name,
          size: totalBytes,
          mimeType: this.file.type || 'application/octet-stream',
          senderDeviceName: detectDeviceLabel(),
          totalChunks,
        },
      })
    );

    const peerIdBytes = new TextEncoder().encode(session.peerId);
    const headerBaseLen = 1 + peerIdBytes.length;

    this.enterTurboPriority();
    try {
      const startTime = performance.now();
      let offset = 0;
      let lastReport = startTime;
      let nextBlockPromise: Promise<ArrayBuffer> | null =
        totalBytes > 0
          ? this.file.slice(0, Math.min(READ_BLOCK_SIZE, totalBytes)).arrayBuffer()
          : null;

      while (offset < totalBytes && !this.closed && ws.readyState === WebSocket.OPEN && nextBlockPromise) {
        const blockBuf = await nextBlockPromise;
        const nextOffset = offset + blockBuf.byteLength;
        nextBlockPromise =
          nextOffset < totalBytes
            ? this.file.slice(nextOffset, Math.min(nextOffset + READ_BLOCK_SIZE, totalBytes)).arrayBuffer()
            : null;

        const blockBytes = new Uint8Array(blockBuf);

        let inner = 0;
        while (inner < blockBytes.length && !this.closed && ws.readyState === WebSocket.OPEN) {
          await waitForWsBuffer(ws);
          if (this.closed || ws.readyState !== WebSocket.OPEN) break;

          const sliceEnd = Math.min(inner + WS_TUNNEL_CHUNK, blockBytes.length);
          const chunkLen = sliceEnd - inner;
          const frame = new Uint8Array(headerBaseLen + chunkLen);
          frame[0] = peerIdBytes.length;
          frame.set(peerIdBytes, 1);
          frame.set(blockBytes.subarray(inner, sliceEnd), headerBaseLen);

          try {
            ws.send(frame.buffer);
          } catch {
            break;
          }
          inner = sliceEnd;
          offset += chunkLen;

          const now = performance.now();
          if (now - lastReport > UI_REPORT_INTERVAL_MS || offset === totalBytes) {
            const elapsedSec = Math.max(0.001, (now - startTime) / 1000);
            this.updatePeerState(session.peerId, {
              status: 'transferring',
              transportMode: 'ws-tunnel',
              bytesTransferred: offset,
              speedBps: offset / elapsedSec,
              message: 'Đang truyền tối đa băng thông (Wi-Fi/4G/5G)...',
            });
            lastReport = now;
          }
        }
      }

      if (!this.closed && ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: 'tunnel-ctrl',
            sessionId: this.credentials.sessionId,
            targetPeerId: session.peerId,
            ctrl: { kind: 'tunnel-end', totalBytes },
          })
        );

        while (ws.bufferedAmount > 0 && ws.readyState === WebSocket.OPEN && !this.closed) {
          await new Promise((r) => setTimeout(r, 20));
        }

        const cur = this.peerStates.get(session.peerId);
        if (cur && cur.status !== 'completed' && !this.closed) {
          this.updatePeerState(session.peerId, {
            status: 'completed',
            bytesTransferred: totalBytes,
            message: 'Đã Gửi Xong',
          });
        }
      }
    } finally {
      this.exitTurboPriority();
    }
  }

  private async handleMqttControlMessage(
    client: MqttWsClient,
    msg: Record<string, unknown>
  ): Promise<void> {
    const root = topicRoot(this.credentials);
    const type = String(msg.type || '');
    const peerId = String(msg.peerId || '');
    if (!peerId) return;

    if (type === 'join-session') {
      if (String(msg.token || '') !== this.credentials.token) {
        client.publishJson(`${root}/ctrl/to-peer/${peerId}`, {
          type: 'error',
          code: 'INVALID_TOKEN',
          message: 'Mã xác thực LocalShare không khớp.',
        });
        return;
      }

      const deviceName = String(msg.deviceName || 'Thiết bị nhận');
      client.publishJson(`${root}/ctrl/to-peer/${peerId}`, {
        type: 'session-joined',
        senderDeviceName: detectDeviceLabel(),
        fileInfo: {
          name: this.file.name,
          size: this.file.size,
          mimeType: this.file.type || 'application/octet-stream',
        },
      });

      const existing = this.peerSessions.get(peerId);
      if (existing) {
        if (!existing.mqttClient || !existing.mqttClient.isConnected) {
          existing.mqttClient = client;
        }
        if (!existing.transferStarted && existing.lastOffer) {
          client.publishJson(`${root}/ctrl/to-peer/${peerId}`, {
            type: 'webrtc-offer',
            sdp: existing.lastOffer,
          });
        }
        return;
      }

      await this.startWebRtcOverMqtt(client, peerId, deviceName);
      return;
    }

    const session = this.peerSessions.get(peerId);
    if (!session) return;

    // Only Receiver's single chosen activeMqtt sends webrtc-answer / ice / tunnel-* messages;
    // locking session.mqttClient here guarantees Sender & Receiver never diverge across brokers.
    if (
      type === 'webrtc-answer' ||
      type === 'ice' ||
      type === 'tunnel-lanes-ready' ||
      type === 'tunnel-ack'
    ) {
      session.mqttClient = client;
    }

    if (type === 'webrtc-answer' && session.pc && msg.sdp) {
      try {
        await session.pc.setRemoteDescription(
          new RTCSessionDescription(msg.sdp as RTCSessionDescriptionInit)
        );
        session.remoteDescSet = true;
        for (const cand of session.pendingCandidates) {
          await session.pc.addIceCandidate(new RTCIceCandidate(cand));
        }
        session.pendingCandidates = [];
      } catch {
        // Fallback timer will handle transition
      }
      return;
    }

    if (type === 'ice' && session.pc && msg.candidate) {
      const cand = msg.candidate as RTCIceCandidateInit;
      if (session.remoteDescSet) {
        try {
          await session.pc.addIceCandidate(new RTCIceCandidate(cand));
        } catch {
          // ignore
        }
      } else {
        session.pendingCandidates.push(cand);
      }
      return;
    }

    if (type === 'tunnel-lanes-ready') {
      session.turboLanesReady = true;
      session.ackWaiter?.({});
      return;
    }

    if (type === 'tunnel-ack') {
      session.ackWaiter?.({
        ackedUpTo: typeof msg.ackedUpTo === 'number' ? msg.ackedUpTo : undefined,
        missing: Array.isArray(msg.missing) ? (msg.missing as number[]) : undefined,
      });
      return;
    }

    if (type === 'transfer-ack') {
      session.ackWaiter?.({});
      this.updatePeerState(peerId, {
        status: 'completed',
        bytesTransferred: this.file.size,
        message: 'Đã Gửi Xong',
      });
    }
  }

  private async startWebRtcOverMqtt(
    client: MqttWsClient,
    peerId: string,
    deviceName: string
  ): Promise<void> {
    const root = topicRoot(this.credentials);
    const pc = new RTCPeerConnection(RTC_CONFIG);
    const dc = pc.createDataChannel('localshare-p2p', { ordered: true });
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = LOW_RTC_BUFFERED;

    const session: SenderPeerSession = {
      peerId,
      deviceName,
      channelType: 'mqtt',
      mqttClient: client,
      pc,
      dc,
      pendingCandidates: [],
      remoteDescSet: false,
      transferStarted: false,
      fallbackTimer: null,
      ackWaiter: null,
    };
    this.peerSessions.set(peerId, session);

    this.peerStates.set(peerId, {
      peerId,
      deviceName,
      status: 'handshaking',
      transportMode: 'webrtc-p2p',
      bytesTransferred: 0,
      totalBytes: this.file.size,
      speedBps: 0,
      message: 'Đang bắt tay LocalShare P2P...',
    });
    this.callbacks.onPeerUpdate(Array.from(this.peerStates.values()));

    pc.onicecandidate = (ev) => {
      if (ev.candidate && !this.closed) {
        session.mqttClient?.publishJson(`${root}/ctrl/to-peer/${peerId}`, {
          type: 'ice',
          candidate: ev.candidate.toJSON(),
        });
      }
    };

    pc.oniceconnectionstatechange = () => {
      if (
        pc.iceConnectionState === 'failed' &&
        !session.transferStarted &&
        !this.closed &&
        this.peerSessions.get(peerId) === session
      ) {
        void this.startMqttEncryptedTunnel(session);
      }
    };

    session.fallbackTimer = window.setTimeout(() => {
      if (
        session.transferStarted ||
        this.closed ||
        dc.readyState === 'open' ||
        this.peerSessions.get(peerId) !== session
      ) {
        return;
      }
      if (pc.iceConnectionState === 'checking' || pc.iceConnectionState === 'connected') {
        session.fallbackTimer = window.setTimeout(() => {
          if (
            !session.transferStarted &&
            !this.closed &&
            dc.readyState !== 'open' &&
            this.peerSessions.get(peerId) === session
          ) {
            void this.startMqttEncryptedTunnel(session);
          }
        }, WEBRTC_CHECKING_GRACE_MS);
        return;
      }
      void this.startMqttEncryptedTunnel(session);
    }, WEBRTC_HANDSHAKE_TIMEOUT_MS);

    dc.onopen = () => {
      if (session.fallbackTimer) {
        window.clearTimeout(session.fallbackTimer);
        session.fallbackTimer = null;
      }
      if (!session.transferStarted && !this.closed && this.peerSessions.get(peerId) === session) {
        session.transferStarted = true;
        this.updatePeerState(peerId, {
          status: 'p2p-ready',
          transportMode: 'webrtc-p2p',
          message: 'Đã bắt tay P2P trực tiếp — truyền tốc độ tối đa...',
        });
        void this.streamOverWebRTC(session, dc);
      }
    };

    dc.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        try {
          const ack = JSON.parse(ev.data) as { type?: string };
          if (ack.type === 'transfer-ack') {
            this.updatePeerState(peerId, {
              status: 'completed',
              bytesTransferred: this.file.size,
              message: 'Đã Gửi Xong',
            });
          }
        } catch {
          // ignore
        }
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    session.lastOffer = offer;
    client.publishJson(`${root}/ctrl/to-peer/${peerId}`, {
      type: 'webrtc-offer',
      sdp: offer,
    });
  }

  /**
   * 2 MB double-buffered read-ahead + adaptive 128 KB SCTP chunks + 8 MB pipeline buffer
   */
  private async streamOverWebRTC(session: SenderPeerSession, dc: RTCDataChannel): Promise<void> {
    const totalBytes = this.file.size;
    const chunkSize = getOptimalWebRtcChunkSize(session.pc);
    const totalChunks = Math.max(1, Math.ceil(totalBytes / chunkSize));

    dc.send(
      JSON.stringify({
        type: 'file-meta',
        name: this.file.name,
        size: totalBytes,
        mimeType: this.file.type || 'application/octet-stream',
        senderDeviceName: detectDeviceLabel(),
        totalChunks,
        chunkSize,
      })
    );

    this.enterTurboPriority();
    try {
      const startTime = performance.now();
      let offset = 0;
      let lastReportTime = startTime;
      let nextBlockPromise: Promise<ArrayBuffer> | null =
        totalBytes > 0
          ? this.file.slice(0, Math.min(READ_BLOCK_SIZE, totalBytes)).arrayBuffer()
          : null;

      while (offset < totalBytes && !this.closed && dc.readyState === 'open' && nextBlockPromise) {
        const blockBuf = await nextBlockPromise;
        const nextOffset = offset + blockBuf.byteLength;
        nextBlockPromise =
          nextOffset < totalBytes
            ? this.file.slice(nextOffset, Math.min(nextOffset + READ_BLOCK_SIZE, totalBytes)).arrayBuffer()
            : null;

        let inner = 0;
        while (inner < blockBuf.byteLength && !this.closed && dc.readyState === 'open') {
          await waitForDcBuffer(dc);
          if (this.closed || dc.readyState !== 'open') break;
          const sliceEnd = Math.min(inner + chunkSize, blockBuf.byteLength);
          const chunkLen = sliceEnd - inner;
          try {
            dc.send(blockBuf.slice(inner, sliceEnd));
          } catch {
            break;
          }
          inner = sliceEnd;
          offset += chunkLen;

          const now = performance.now();
          if (now - lastReportTime > UI_REPORT_INTERVAL_MS || offset === totalBytes) {
            const elapsedSec = Math.max(0.001, (now - startTime) / 1000);
            this.updatePeerState(session.peerId, {
              status: 'transferring',
              transportMode: 'webrtc-p2p',
              bytesTransferred: offset,
              speedBps: offset / elapsedSec,
              message: 'Đang ưu tiên truyền tối đa P2P...',
            });
            lastReportTime = now;
          }
        }
      }

      if (!this.closed && dc.readyState === 'open') {
        dc.send(JSON.stringify({ type: 'file-end', totalBytes }));
        if (dc.bufferedAmount > 0) {
          const drainStart = performance.now();
          while (
            dc.bufferedAmount > 0 &&
            dc.readyState === 'open' &&
            !this.closed &&
            performance.now() - drainStart < 4000
          ) {
            await new Promise((r) => setTimeout(r, 20));
          }
        }

        const current = this.peerStates.get(session.peerId);
        if (current && current.status !== 'completed' && !this.closed) {
          this.updatePeerState(session.peerId, {
            status: 'completed',
            bytesTransferred: totalBytes,
            message: 'Đã Gửi Xong',
          });
        }
      }
    } finally {
      this.exitTurboPriority();
    }
  }

  /**
   * Turbo 4-Lane Striped Sliding-Window AES-GCM Tunnel (GitHub Pages / 4G-to-4G max bandwidth)
   * Opens temporary multi-socket lanes during transfer and tears them down immediately when done.
   */
  private async startMqttEncryptedTunnel(session: SenderPeerSession): Promise<void> {
    const mqtt = session.mqttClient;
    if (
      session.transferStarted ||
      this.closed ||
      !mqtt ||
      this.peerSessions.get(session.peerId) !== session
    ) {
      return;
    }
    session.transferStarted = true;

    if (session.fallbackTimer) {
      window.clearTimeout(session.fallbackTimer);
      session.fallbackTimer = null;
    }

    try {
      session.pc?.close();
    } catch {
      // ignore
    }
    session.pc = null;
    session.dc = null;

    const root = topicRoot(this.credentials);
    const originalBytes = this.file.size;

    this.enterTurboPriority();
    const turboLanes: MqttWsClient[] = [];
    const encryptedCache = new Map<number, Uint8Array>();
    const encryptPromises = new Map<number, Promise<Uint8Array>>();

    try {
      this.updatePeerState(session.peerId, {
        status: 'transferring',
        transportMode: 'wss-tunnel',
        bytesTransferred: 0,
        speedBps: 0,
        message: 'Đang bật 4 luồng tăng tốc & ưu tiên tối đa băng thông...',
      });

      // Spawn temporary HiveMQ Turbo Data Lanes (closed immediately in finally when transfer finishes)
      for (let i = 0; i < TURBO_TUNNEL_LANES; i++) {
        const laneClient = new MqttWsClient(
          `ts_${i}_${this.credentials.sessionId}_${session.peerId.slice(-4)}`,
          [TURBO_MQTT_BROKER]
        );
        laneClient.setPingPaused(true);
        laneClient.onConnected = () => {
          session.ackWaiter?.({});
        };
        turboLanes.push(laneClient);
        laneClient.connect();
      }

      const { blob: wireBlob, compressed } = await prepareTunnelPayload(this.file);
      if (this.closed || this.peerSessions.get(session.peerId) !== session) return;

      const wireBytes = wireBlob.size;
      const totalChunks = Math.ceil(wireBytes / WSS_TUNNEL_CHUNK);

      mqtt.publishJson(`${root}/ctrl/to-peer/${session.peerId}`, {
        type: 'tunnel-meta',
        name: this.file.name,
        size: originalBytes,
        wireSize: wireBytes,
        compressed,
        chunkSize: WSS_TUNNEL_CHUNK,
        turboLanes: TURBO_TUNNEL_LANES,
        mimeType: this.file.type || 'application/octet-stream',
        senderDeviceName: detectDeviceLabel(),
        totalChunks,
      });

      const aesKey = await this.aesKeyPromise;

      const getEncryptedFrame = (seq: number): Promise<Uint8Array> => {
        const cached = encryptedCache.get(seq);
        if (cached) return Promise.resolve(cached);
        let pending = encryptPromises.get(seq);
        if (!pending) {
          const start = seq * WSS_TUNNEL_CHUNK;
          const end = Math.min(start + WSS_TUNNEL_CHUNK, wireBytes);
          pending = wireBlob
            .slice(start, end)
            .arrayBuffer()
            .then((buf) =>
              packEncryptedTunnelFrame(seq, new Uint8Array(buf), aesKey, this.credentials.token)
            )
            .then((frame) => {
              encryptedCache.set(seq, frame);
              encryptPromises.delete(seq);
              return frame;
            });
          encryptPromises.set(seq, pending);
        }
        return pending;
      };

      const preEncryptAhead = (fromSeq: number, count: number) => {
        const limit = Math.min(totalChunks, fromSeq + count);
        for (let s = fromSeq; s < limit; s++) {
          if (!encryptedCache.has(s) && !encryptPromises.has(s)) {
            void getEncryptedFrame(s);
          }
        }
      };

      preEncryptAhead(0, 12);

      const startTime = performance.now();
      let lastReportTime = startTime;
      let ackedUpTo = -1;
      let sendCursor = 0;
      let laneCursor = 0;
      let lastSyncAt = 0;
      let lastProgressAt = Date.now();
      const inFlight = new Map<number, number>();
      const retransmitQueue = new Set<number>();

      let wakeNotify: (() => void) | null = null;
      const notifyLoop = () => {
        if (wakeNotify) {
          const fn = wakeNotify;
          wakeNotify = null;
          fn();
        }
      };

      session.ackWaiter = (ack) => {
        const ackTs = Date.now();
        if (typeof ack.ackedUpTo === 'number' && ack.ackedUpTo > ackedUpTo) {
          ackedUpTo = ack.ackedUpTo;
          lastProgressAt = ackTs;
          for (const seq of Array.from(inFlight.keys())) {
            if (seq <= ackedUpTo) inFlight.delete(seq);
          }
          for (const seq of Array.from(encryptedCache.keys())) {
            if (seq <= ackedUpTo) encryptedCache.delete(seq);
          }
          for (const seq of Array.from(retransmitQueue)) {
            if (seq <= ackedUpTo) retransmitQueue.delete(seq);
          }
        }
        if (ack.missing && ack.missing.length > 0) {
          for (const m of ack.missing) {
            if (m > ackedUpTo && m < totalChunks) {
              const sentAt = inFlight.get(m);
              if (sentAt === undefined || ackTs - sentAt > 650) {
                inFlight.delete(m);
                retransmitQueue.add(m);
              }
            }
          }
        }
        notifyLoop();
      };

      const waitLoopTick = (ms: number) =>
        new Promise<void>((resolve) => {
          const timer = window.setTimeout(() => {
            if (wakeNotify === onWake) wakeNotify = null;
            resolve();
          }, ms);
          const onWake = () => {
            window.clearTimeout(timer);
            resolve();
          };
          wakeNotify = onWake;
        });

      preEncryptAhead(0, 12);

      while (
        ackedUpTo < totalChunks - 1 &&
        !this.closed &&
        this.peerSessions.get(session.peerId) === session
      ) {
        const nowMs = Date.now();

        // Collect active data pipes: 4 parallel HiveMQ lanes once receiver subscribed, else primary MQTT
        const pipes: Array<{ client: MqttWsClient; topic: string }> = [];
        if (session.turboLanesReady) {
          for (let i = 0; i < turboLanes.length; i++) {
            if (turboLanes[i].isConnected) {
              pipes.push({
                client: turboLanes[i],
                topic: `${root}/data/to-peer/${session.peerId}/lane/${i}`,
              });
            }
          }
        }
        if (pipes.length < 2 && session.mqttClient?.isConnected) {
          pipes.push({
            client: session.mqttClient,
            topic: `${root}/data/to-peer/${session.peerId}`,
          });
        }

        // Re-queue timed-out in-flight chunks for selective retransmission
        for (const [seq, sentAt] of inFlight.entries()) {
          if (nowMs - sentAt > 1600) {
            inFlight.delete(seq);
            retransmitQueue.add(seq);
          }
        }

        const effectiveWindow =
          pipes.length >= 3 ? WSS_WINDOW_CHUNKS : Math.min(8, WSS_WINDOW_CHUNKS);
        let dispatchedAny = false;

        if (pipes.length > 0) {
          preEncryptAhead(sendCursor, 12);

          while (inFlight.size < effectiveWindow) {
            if (this.closed || this.peerSessions.get(session.peerId) !== session) break;

            let nextSeq: number | null = null;
            let fromRetry = false;
            if (retransmitQueue.size > 0) {
              const sorted = Array.from(retransmitQueue).sort((a, b) => a - b);
              nextSeq = sorted[0];
              fromRetry = true;
            } else if (sendCursor < totalChunks) {
              while (sendCursor < totalChunks && inFlight.has(sendCursor)) {
                sendCursor += 1;
              }
              if (sendCursor < totalChunks) {
                nextSeq = sendCursor;
              }
            }

            if (nextSeq === null) break;

            // Find an un-congested pipe BEFORE advancing sendCursor
            let chosen: { client: MqttWsClient; topic: string } | null = null;
            for (let attempt = 0; attempt < pipes.length; attempt++) {
              const cand = pipes[(laneCursor + attempt) % pipes.length];
              if (cand.client.bufferedAmount < WSS_LANE_MAX_BUFFERED) {
                chosen = cand;
                laneCursor = (laneCursor + attempt + 1) % pipes.length;
                break;
              }
            }
            if (!chosen) break;

            const frame = await getEncryptedFrame(nextSeq);
            if (this.closed || this.peerSessions.get(session.peerId) !== session) break;

            chosen.client.publishBinary(chosen.topic, frame);
            inFlight.set(nextSeq, Date.now());
            if (fromRetry) {
              retransmitQueue.delete(nextSeq);
            } else {
              sendCursor = nextSeq + 1;
              preEncryptAhead(sendCursor, 12);
            }
            dispatchedAny = true;
          }
        }

        // Periodic sync beacon for tail packets or quiet intervals
        if (
          session.mqttClient?.isConnected &&
          nowMs - lastSyncAt > (sendCursor >= totalChunks ? 320 : 650)
        ) {
          lastSyncAt = nowMs;
          session.mqttClient.publishJson(`${root}/ctrl/to-peer/${session.peerId}`, {
            type: 'tunnel-sync',
            upTo: Math.min(totalChunks - 1, Math.max(0, sendCursor - 1)),
            finalSync: sendCursor >= totalChunks,
          });
        }

        const nowPerf = performance.now();
        if (nowPerf - lastReportTime > UI_REPORT_INTERVAL_MS || ackedUpTo >= totalChunks - 1) {
          const acknowledgedChunks = Math.max(0, ackedUpTo + 1);
          const sentEstimate = Math.max(acknowledgedChunks, sendCursor - inFlight.size);
          const progressChunks = Math.min(totalChunks, Math.round((acknowledgedChunks + sentEstimate) / 2));
          const mappedOriginalSent =
            totalChunks > 0
              ? Math.min(originalBytes, Math.round((progressChunks / totalChunks) * originalBytes))
              : originalBytes;
          const elapsedSec = Math.max(0.001, (nowPerf - startTime) / 1000);

          this.updatePeerState(session.peerId, {
            status: 'transferring',
            transportMode: 'wss-tunnel',
            bytesTransferred: mappedOriginalSent,
            speedBps: mappedOriginalSent / elapsedSec,
            message:
              pipes.length >= 3
                ? compressed
                  ? 'Đang tăng tốc 4 luồng + nén tối đa băng thông...'
                  : 'Đang tăng tốc 4 luồng tối đa băng thông...'
                : 'Đang truyền qua đường hầm mã hóa tốc độ cao...',
          });
          lastReportTime = nowPerf;
        }

        if (Date.now() - lastProgressAt > 18000) {
          this.updatePeerState(session.peerId, {
            status: 'error',
            message: 'Mất kết nối mạng trong lúc truyền tệp.',
          });
          return;
        }

        await waitLoopTick(dispatchedAny ? 10 : 25);
      }

      if (!this.closed && this.peerSessions.get(session.peerId) === session) {
        session.mqttClient?.publishJson(`${root}/ctrl/to-peer/${session.peerId}`, {
          type: 'tunnel-end',
          totalBytes: originalBytes,
          totalChunks,
          compressed,
        });

        await new Promise((r) => setTimeout(r, 350));
        const cur = this.peerStates.get(session.peerId);
        if (cur && cur.status !== 'completed' && !this.closed) {
          this.updatePeerState(session.peerId, {
            status: 'completed',
            bytesTransferred: originalBytes,
            message: 'Đã Gửi Xong',
          });
        }
      }
    } finally {
      // Immediately tear down extra Turbo lanes & restore idle bandwidth ("truyền xong trả lại băng thông")
      session.ackWaiter = null;
      session.turboLanesReady = false;
      encryptedCache.clear();
      encryptPromises.clear();
      for (const lane of turboLanes) {
        lane.close();
      }
      this.exitTurboPriority();
    }
  }

  private startAirCat(): void {
    if (this.closed) return;
    if (this.aircatPeer && !this.aircatPeer.destroyed) return;

    let peer: Peer;
    try {
      peer = new Peer(getAirCatPeerId(this.credentials), {
        secure: true,
        debug: 0,
        pingInterval: 15000,
        config: RTC_CONFIG,
      });
    } catch {
      return;
    }
    this.aircatPeer = peer;

    peer.on('open', () => {
      if (!this.closed) {
        this.markRegistered();
      }
    });

    peer.on('connection', (conn) => {
      if (this.closed) {
        conn.close();
        return;
      }
      this.handleAirCatIncomingConnection(conn);
    });

    peer.on('disconnected', () => {
      if (!this.closed && !peer.destroyed) {
        if (this.aircatRetryTimer) window.clearTimeout(this.aircatRetryTimer);
        this.aircatRetryTimer = window.setTimeout(() => {
          if (!this.closed && !peer.destroyed && peer.disconnected) {
            try {
              peer.reconnect();
            } catch {
              // ignore
            }
          }
        }, 1800);
      }
    });

    peer.on('error', () => {
      // Do not fail overall session because LocalShare /ws + MQTT remain active
      if (!this.closed && peer.destroyed) {
        if (this.aircatRetryTimer) window.clearTimeout(this.aircatRetryTimer);
        this.aircatRetryTimer = window.setTimeout(() => {
          if (!this.closed) this.startAirCat();
        }, 4000);
      }
    });
  }

  private handleAirCatIncomingConnection(conn: DataConnection): void {
    const meta = (conn.metadata || {}) as { peerId?: string; token?: string; deviceName?: string };
    const peerId = String(meta.peerId || `ac_${conn.connectionId}`);
    const deviceName = String(meta.deviceName || 'Thiết bị AirCat');

    let verified = meta.token === this.credentials.token;
    let started = false;

    const sendJoined = () => {
      if (!conn.open) return;
      conn.send(
        JSON.stringify({
          type: 'aircat-joined',
          senderDeviceName: detectDeviceLabel(),
          fileInfo: {
            name: this.file.name,
            size: this.file.size,
            mimeType: this.file.type || 'application/octet-stream',
          },
        })
      );
    };

    conn.on('open', () => {
      if (this.closed) {
        conn.close();
        return;
      }
      if (verified) {
        sendJoined();
      }
    });

    conn.on('data', (raw) => {
      if (this.closed || typeof raw !== 'string') return;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(raw);
      } catch {
        return;
      }

      const type = String(msg.type || '');
      if (type === 'aircat-hello') {
        if (String(msg.token || '') !== this.credentials.token) {
          conn.send(
            JSON.stringify({
              type: 'error',
              code: 'INVALID_TOKEN',
              message: 'Mã xác thực LocalShare không khớp.',
            })
          );
          window.setTimeout(() => conn.close(), 100);
          return;
        }
        verified = true;
        sendJoined();
      } else if (type === 'aircat-ready' && verified && !started) {
        started = true;
        // Cancel any earlier MQTT/WS handshake session & fallback timer for this same peerId
        const previous = this.peerSessions.get(peerId);
        if (previous) {
          previous.transferStarted = true;
          if (previous.fallbackTimer) {
            window.clearTimeout(previous.fallbackTimer);
            previous.fallbackTimer = null;
          }
          try {
            previous.dc?.close();
          } catch {
            // ignore
          }
          try {
            previous.pc?.close();
          } catch {
            // ignore
          }
        }
        const session: SenderPeerSession = {
          peerId,
          deviceName: String(msg.deviceName || deviceName),
          channelType: 'aircat',
          aircatConn: conn,
          pc: conn.peerConnection ?? null,
          dc: conn.dataChannel ?? null,
          pendingCandidates: [],
          remoteDescSet: true,
          transferStarted: true,
          fallbackTimer: null,
          ackWaiter: null,
        };
        this.peerSessions.set(peerId, session);
        this.peerStates.set(peerId, {
          peerId,
          deviceName: session.deviceName,
          status: 'p2p-ready',
          transportMode: 'aircat-p2p',
          bytesTransferred: 0,
          totalBytes: this.file.size,
          speedBps: 0,
          message: 'Đã kết nối AirCat P2P trực tiếp — truyền tốc độ tối đa...',
        });
        this.callbacks.onPeerUpdate(Array.from(this.peerStates.values()));
        void this.streamOverAirCat(session, conn);
      } else if (type === 'transfer-ack') {
        this.updatePeerState(peerId, {
          status: 'completed',
          bytesTransferred: this.file.size,
          message: 'Đã Gửi Xong',
        });
      }
    });

    conn.on('close', () => {
      // If receiver closed because another plane won before aircat-ready, clean up quietly
      if (!started) {
        const cur = this.peerSessions.get(peerId);
        if (cur?.aircatConn === conn) {
          this.peerSessions.delete(peerId);
        }
      }
    });
  }

  private async streamOverAirCat(session: SenderPeerSession, conn: DataConnection): Promise<void> {
    const totalBytes = this.file.size;
    const chunkSize = getOptimalWebRtcChunkSize(conn.peerConnection ?? null);
    const totalChunks = Math.max(1, Math.ceil(totalBytes / chunkSize));

    conn.send(
      JSON.stringify({
        type: 'file-meta',
        name: this.file.name,
        size: totalBytes,
        mimeType: this.file.type || 'application/octet-stream',
        senderDeviceName: detectDeviceLabel(),
        totalChunks,
        chunkSize,
      })
    );

    this.enterTurboPriority();
    try {
      const startTime = performance.now();
      let offset = 0;
      let lastReportTime = startTime;
      let nextBlockPromise: Promise<ArrayBuffer> | null =
        totalBytes > 0
          ? this.file.slice(0, Math.min(READ_BLOCK_SIZE, totalBytes)).arrayBuffer()
          : null;

      while (offset < totalBytes && !this.closed && conn.open && nextBlockPromise) {
        const blockBuf = await nextBlockPromise;
        const nextOffset = offset + blockBuf.byteLength;
        nextBlockPromise =
          nextOffset < totalBytes
            ? this.file.slice(nextOffset, Math.min(nextOffset + READ_BLOCK_SIZE, totalBytes)).arrayBuffer()
            : null;

        let inner = 0;
        while (inner < blockBuf.byteLength && !this.closed && conn.open) {
          if (conn.dataChannel) {
            await waitForDcBuffer(conn.dataChannel);
          }
          if (this.closed || !conn.open) break;

          const sliceEnd = Math.min(inner + chunkSize, blockBuf.byteLength);
          const chunkLen = sliceEnd - inner;
          try {
            if (conn.dataChannel && conn.dataChannel.readyState === 'open') {
              conn.dataChannel.send(blockBuf.slice(inner, sliceEnd));
            } else {
              conn.send(blockBuf.slice(inner, sliceEnd));
            }
          } catch {
            break;
          }
          inner = sliceEnd;
          offset += chunkLen;

          const now = performance.now();
          if (now - lastReportTime > UI_REPORT_INTERVAL_MS || offset === totalBytes) {
            const elapsedSec = Math.max(0.001, (now - startTime) / 1000);
            this.updatePeerState(session.peerId, {
              status: 'transferring',
              transportMode: 'aircat-p2p',
              bytesTransferred: offset,
              speedBps: offset / elapsedSec,
              message: 'Đang ưu tiên truyền tối đa qua AirCat P2P...',
            });
            lastReportTime = now;
          }
        }
      }

      if (!this.closed && conn.open) {
        conn.send(JSON.stringify({ type: 'file-end', totalBytes }));
        const dc = conn.dataChannel;
        if (dc && dc.bufferedAmount > 0) {
          const drainStart = performance.now();
          while (
            dc.bufferedAmount > 0 &&
            conn.open &&
            !this.closed &&
            performance.now() - drainStart < 4000
          ) {
            await new Promise((r) => setTimeout(r, 20));
          }
        }

        const current = this.peerStates.get(session.peerId);
        if (current && current.status !== 'completed' && !this.closed) {
          this.updatePeerState(session.peerId, {
            status: 'completed',
            bytesTransferred: totalBytes,
            message: 'Đã Gửi Xong',
          });
        }
      }
    } finally {
      this.exitTurboPriority();
    }
  }

  private updatePeerState(peerId: string, patch: Partial<PeerProgressState>): void {
    const existing = this.peerStates.get(peerId);
    if (!existing) return;
    this.peerStates.set(peerId, { ...existing, ...patch });
    this.callbacks.onPeerUpdate(Array.from(this.peerStates.values()));
  }

  close(): void {
    this.closed = true;
    this.activeTransfers = 0;
    const lock = this.wakeLock;
    this.wakeLock = null;
    void releaseScreenWakeLock(lock);
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.wakeListener);
    }
    if (typeof window !== 'undefined') {
      window.removeEventListener('online', this.wakeListener);
    }
    if (this.localWsPingTimer) {
      window.clearInterval(this.localWsPingTimer);
      this.localWsPingTimer = null;
    }
    if (this.localWsReconnectTimer) {
      window.clearTimeout(this.localWsReconnectTimer);
      this.localWsReconnectTimer = null;
    }
    if (this.aircatRetryTimer) {
      window.clearTimeout(this.aircatRetryTimer);
      this.aircatRetryTimer = null;
    }
    for (const session of this.peerSessions.values()) {
      if (session.fallbackTimer) window.clearTimeout(session.fallbackTimer);
      try {
        session.aircatConn?.close();
      } catch {
        // ignore
      }
      try {
        session.pc?.close();
      } catch {
        // ignore
      }
    }
    this.peerSessions.clear();
    if (this.aircatPeer) {
      try {
        this.aircatPeer.destroy();
      } catch {
        // ignore
      }
      this.aircatPeer = null;
    }
    for (const client of this.mqttClients) {
      client.close();
    }
    this.mqttClients = [];
    if (this.localWs) {
      if (this.localWs.readyState === WebSocket.OPEN) {
        this.localWs.send(JSON.stringify({ type: 'unregister-session' }));
      }
      this.localWs.close();
      this.localWs = null;
    }
  }
}

export interface ReceiverCallbacks {
  onStatus: (state: {
    status: PeerTransferStatus;
    message: string;
    fileInfo?: FileMetadata;
    senderDeviceName?: string;
    bytesTransferred: number;
    totalBytes: number;
    speedBps: number;
    transportMode: TransportMode;
  }) => void;
  onCompleted: (result: ReceivedFileResult) => void;
  onError: (message: string) => void;
}

/**
 * Triple-plane racing Receiver:
 * Simultaneously probes:
 * 1) Same-origin /ws (Node binary tunnel + WebRTC signaling)
 * 2) Global MQTT-WSS brokers (EMQX + HiveMQ encrypted tunnel + WebRTC signaling)
 * 3) AirCat P2P (PeerJS 0.peerjs.com over port 443)
 * Whichever discovers and handshakes first wins and closes unused probes.
 * Never expires QR sessions prematurely; keeps retrying until found or user cancels.
 */
export class LocalShareReceiver {
  private mqttProbes: MqttWsClient[] = [];
  private activeMqtt: MqttWsClient | null = null;
  private aircatPeer: Peer | null = null;
  private aircatConn: DataConnection | null = null;
  private aircatRetryTimer: number | null = null;
  private localWs: WebSocket | null = null;
  private pc: RTCPeerConnection | null = null;
  private dc: RTCDataChannel | null = null;
  private pendingCandidates: RTCIceCandidateInit[] = [];
  private remoteDescSet = false;
  private peerId = `r_${Math.random().toString(36).slice(2, 10)}`;
  private payload: LocalShareQRPayload;
  private callbacks: ReceiverCallbacks;
  private aesKeyPromise: Promise<CryptoKey | null>;
  private fileInfo: FileMetadata | null = null;
  private senderDeviceName = 'Thiết bị gửi';
  private webrtcChunks: ArrayBuffer[] = [];
  private wsTunnelChunks: ArrayBuffer[] = [];
  private tunnelChunks = new Map<number, ArrayBuffer>();
  private tunnelQueue: Promise<void> = Promise.resolve();
  private turboDataLanes: MqttWsClient[] = [];
  private tunnelBytesReceived = 0;
  private tunnelWireSize = 0;
  private tunnelCompressed = false;
  private tunnelTotalChunks = 0;
  private tunnelMaxSeq = -1;
  private tunnelHighestContiguous = -1;
  private tunnelAckCounter = 0;
  private tunnelCompletedAckSent = false;
  private tunnelStartTime = 0;
  private lastUiReportTime = 0;
  private wakeLock: WakeLockSentinelLike | null = null;
  private bytesReceived = 0;
  private startTime = 0;
  private transportMode: TransportMode = 'webrtc-p2p';
  private joined = false;
  private dataTransferStarted = false;
  private completed = false;
  private closed = false;
  private joinRetryTimer: number | null = null;
  private secondBrokerTimer: number | null = null;
  private wakeListener = () => this.handleWakeUp();

  private enterTransferPriority(): void {
    this.activeMqtt?.setPingPaused(true);
    if (!this.wakeLock) {
      void acquireScreenWakeLock().then((lock) => {
        if (this.closed || this.completed) {
          void releaseScreenWakeLock(lock);
        } else {
          this.wakeLock = lock;
        }
      });
    }
  }

  private exitTransferPriority(): void {
    this.cleanupTurboLanes();
    this.activeMqtt?.setPingPaused(false);
    const lock = this.wakeLock;
    this.wakeLock = null;
    void releaseScreenWakeLock(lock);
  }

  private cleanupTurboLanes(): void {
    for (const lane of this.turboDataLanes) {
      lane.close();
    }
    this.turboDataLanes = [];
  }

  constructor(payload: LocalShareQRPayload, callbacks: ReceiverCallbacks) {
    this.payload = payload;
    this.callbacks = callbacks;
    this.aesKeyPromise = deriveAesKey(payload);
  }

  start(): void {
    this.callbacks.onStatus({
      status: 'handshaking',
      message: 'Đang dò tìm qua LocalShare + AirCat...',
      bytesTransferred: 0,
      totalBytes: 0,
      speedBps: 0,
      transportMode: 'webrtc-p2p',
    });

    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this.wakeListener);
    }
    if (typeof window !== 'undefined') {
      window.addEventListener('online', this.wakeListener);
    }

    // Plane 1: MQTT-WSS probes across all public brokers
    this.startMqttProbes();
    // Plane 2: AirCat P2P (PeerJS 443) probe in parallel
    this.startAirCatProbe();
    // Plane 3: Same-origin /ws probe in parallel (skipped cleanly on GitHub Pages)
    void this.tryLocalWsProbe();
  }

  private handleWakeUp(): void {
    if (this.closed || this.completed) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    for (const client of this.mqttProbes) {
      client.ensureAlive();
    }
    this.activeMqtt?.ensureAlive();
    if (!this.dataTransferStarted && this.aircatPeer) {
      if (this.aircatPeer.destroyed) {
        this.startAirCatProbe();
      } else if (this.aircatPeer.disconnected) {
        try {
          this.aircatPeer.reconnect();
        } catch {
          // ignore
        }
      }
    }
  }

  private async tryLocalWsProbe(): Promise<void> {
    const hasLocalServer = await checkLocalWsAvailable();
    if (this.closed || this.joined || !hasLocalServer) return;

    let ws: WebSocket;
    try {
      ws = new WebSocket(getRelativeWebSocketUrl());
    } catch {
      return;
    }
    ws.binaryType = 'arraybuffer';
    this.localWs = ws;

    ws.onopen = () => {
      if (this.closed || this.joined) {
        ws.close();
        return;
      }
      ws.send(
        JSON.stringify({
          type: 'join-session',
          sessionId: this.payload.sessionId,
          token: this.payload.token,
          deviceName: detectDeviceLabel(),
        })
      );
    };

    ws.onmessage = async (event) => {
      if (this.closed) return;

      if (event.data instanceof ArrayBuffer) {
        if (this.completed) return;
        this.wsTunnelChunks.push(event.data);
        this.bytesReceived += event.data.byteLength;
        const now = performance.now();
        if (this.startTime === 0) this.startTime = now;

        const total = this.fileInfo?.size || this.bytesReceived;
        if (now - this.lastUiReportTime >= UI_REPORT_INTERVAL_MS || this.bytesReceived >= total) {
          this.lastUiReportTime = now;
          const elapsedSec = Math.max(0.001, (now - this.startTime) / 1000);
          this.callbacks.onStatus({
            status: 'transferring',
            message: 'Đang nhận tối đa băng thông...',
            fileInfo: this.fileInfo || undefined,
            senderDeviceName: this.senderDeviceName,
            bytesTransferred: this.bytesReceived,
            totalBytes: total,
            speedBps: this.bytesReceived / elapsedSec,
            transportMode: 'ws-tunnel',
          });
        }
        return;
      }

      if (typeof event.data !== 'string') return;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }

      const type = String(msg.type || '');
      if (type === 'session-joined') {
        if (this.joined) return;
        this.joined = true;
        this.cleanupUnusedMqttProbes(null);
        this.cleanupAirCatProbe();

        this.fileInfo = msg.fileInfo as FileMetadata;
        this.senderDeviceName = String(msg.senderDeviceName || 'Thiết bị gửi');
        this.setupWebRTCPeer((payload) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(
              JSON.stringify({
                type: 'signal',
                sessionId: this.payload.sessionId,
                targetPeerId: 'sender',
                signal: payload,
              })
            );
          }
        });

        this.callbacks.onStatus({
          status: 'handshaking',
          message: `Đã thấy ${this.senderDeviceName} — đang bắt tay P2P...`,
          fileInfo: this.fileInfo,
          senderDeviceName: this.senderDeviceName,
          bytesTransferred: 0,
          totalBytes: this.fileInfo.size,
          speedBps: 0,
          transportMode: 'webrtc-p2p',
        });
      } else if (type === 'signal' && this.pc) {
        const signal = msg.signal as
          | { sdp?: RTCSessionDescriptionInit; candidate?: RTCIceCandidateInit }
          | undefined;
        if (!signal) return;
        try {
          if (signal.sdp) {
            await this.pc.setRemoteDescription(new RTCSessionDescription(signal.sdp));
            this.remoteDescSet = true;
            for (const c of this.pendingCandidates) {
              await this.pc.addIceCandidate(new RTCIceCandidate(c));
            }
            this.pendingCandidates = [];
            if (signal.sdp.type === 'offer') {
              const answer = await this.pc.createAnswer();
              await this.pc.setLocalDescription(answer);
              ws.send(
                JSON.stringify({
                  type: 'signal',
                  sessionId: this.payload.sessionId,
                  targetPeerId: 'sender',
                  signal: { sdp: answer },
                })
              );
            }
          }
          if (signal.candidate) {
            if (this.remoteDescSet) {
              await this.pc.addIceCandidate(new RTCIceCandidate(signal.candidate));
            } else {
              this.pendingCandidates.push(signal.candidate);
            }
          }
        } catch {
          // Ignore if transitioning to ws-tunnel
        }
      } else if (type === 'tunnel-ctrl') {
        const ctrl = msg.ctrl as {
          kind?: string;
          name?: string;
          size?: number;
          mimeType?: string;
          senderDeviceName?: string;
        };
        if (ctrl?.kind === 'tunnel-meta') {
          if (this.dataTransferStarted || this.closed) return;
          this.dataTransferStarted = true;
          this.cleanupAirCatProbe();
          this.enterTransferPriority();
          try {
            this.pc?.close();
          } catch {
            // ignore
          }
          this.pc = null;
          this.dc = null;
          this.transportMode = 'ws-tunnel';
          this.wsTunnelChunks = [];
          this.bytesReceived = 0;
          this.startTime = performance.now();
          if (ctrl.senderDeviceName) this.senderDeviceName = ctrl.senderDeviceName;
          this.fileInfo = {
            name: ctrl.name || this.fileInfo?.name || 'tep-nhan-duoc',
            size: ctrl.size ?? this.fileInfo?.size ?? 0,
            mimeType: ctrl.mimeType || this.fileInfo?.mimeType || 'application/octet-stream',
          };
          this.callbacks.onStatus({
            status: 'transferring',
            message: 'Đang nhận tệp qua đường hầm tốc độ cao...',
            fileInfo: this.fileInfo,
            senderDeviceName: this.senderDeviceName,
            bytesTransferred: 0,
            totalBytes: this.fileInfo.size,
            speedBps: 0,
            transportMode: 'ws-tunnel',
          });
        } else if (ctrl?.kind === 'tunnel-end') {
          this.finalizeDownload(this.wsTunnelChunks, () => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(
                JSON.stringify({
                  type: 'tunnel-ctrl',
                  sessionId: this.payload.sessionId,
                  targetPeerId: 'sender',
                  ctrl: { kind: 'transfer-ack' },
                })
              );
            }
          });
        }
      } else if (type === 'session-closed' && !this.completed) {
        this.callbacks.onError(String(msg.reason || 'Thiết bị gửi đã đóng trang chia sẻ.'));
      } else if (type === 'error') {
        const code = String(msg.code || '');
        if (code === 'INVALID_TOKEN') {
          this.callbacks.onError(String(msg.message || 'Mã xác thực LocalShare không khớp.'));
        } else {
          // SESSION_NOT_FOUND / SENDER_OFFLINE on this /ws origin: close localWs quietly and let MQTT-WSS find the sender!
          if (!this.joined) {
            try {
              ws.close();
            } catch {
              // ignore
            }
            if (this.localWs === ws) this.localWs = null;
          }
        }
      }
    };
  }

  private startMqttProbes(): void {
    const root = topicRoot(this.payload);

    const launchBrokerProbe = (brokerIndex: number) => {
      if (this.closed || this.joined || brokerIndex >= PUBLIC_MQTT_BROKERS.length) return;
      const client = new MqttWsClient(`rcv${brokerIndex}_${this.peerId}`, [PUBLIC_MQTT_BROKERS[brokerIndex]]);
      client.subscribe(`${root}/ctrl/to-peer/${this.peerId}`);
      client.subscribe(`${root}/data/to-peer/${this.peerId}`);

      client.onConnected = () => {
        if (this.closed || this.joined) return;
        client.publishJson(`${root}/ctrl/to-sender`, {
          type: 'join-session',
          peerId: this.peerId,
          token: this.payload.token,
          deviceName: detectDeviceLabel(),
        });
      };

      client.onMessage = (topic, payloadBytes) => {
        if (this.closed) return;
        if (topic === `${root}/ctrl/to-peer/${this.peerId}`) {
          let msg: Record<string, unknown>;
          try {
            msg = JSON.parse(new TextDecoder().decode(payloadBytes));
          } catch {
            return;
          }
          const t = String(msg.type || '');
          if (t === 'tunnel-meta' || t === 'tunnel-sync' || t === 'tunnel-end') {
            this.tunnelQueue = this.tunnelQueue.then(() => this.handleMqttControlMessage(client, msg));
          } else {
            void this.handleMqttControlMessage(client, msg);
          }
        } else if (topic === `${root}/data/to-peer/${this.peerId}`) {
          const frameCopy = new Uint8Array(payloadBytes.length);
          frameCopy.set(payloadBytes);
          const decodedPromise = this.decodeTunnelFrame(frameCopy);
          this.tunnelQueue = this.tunnelQueue.then(async () => {
            const decoded = await decodedPromise;
            if (decoded) this.commitDecodedTunnelFrame(decoded);
          });
        }
      };

      this.mqttProbes.push(client);
      client.connect();
    };

    // Start broker 0 immediately
    launchBrokerProbe(0);

    // Start broker 1 after 900ms if not yet joined so both Wi-Fi and 4G carriers find a match quickly
    if (PUBLIC_MQTT_BROKERS.length > 1) {
      this.secondBrokerTimer = window.setTimeout(() => {
        launchBrokerProbe(1);
      }, 900);
    }

    // Persistent join retries — NEVER expires the QR code unless user closes/cancels
    let retryTick = 0;
    this.joinRetryTimer = window.setInterval(() => {
      if (this.closed || this.joined || this.completed) {
        if (this.joinRetryTimer) {
          window.clearInterval(this.joinRetryTimer);
          this.joinRetryTimer = null;
        }
        return;
      }

      retryTick += 1;
      for (const client of this.mqttProbes) {
        if (client.isConnected) {
          client.publishJson(`${root}/ctrl/to-sender`, {
            type: 'join-session',
            peerId: this.peerId,
            token: this.payload.token,
            deviceName: detectDeviceLabel(),
          });
        }
      }

      if (retryTick === 4 && !this.joined) {
        this.callbacks.onStatus({
          status: 'handshaking',
          message: 'Đang chờ thiết bị gửi phản hồi (giữ trang bên gửi đang mở)...',
          bytesTransferred: 0,
          totalBytes: 0,
          speedBps: 0,
          transportMode: 'webrtc-p2p',
        });
      }
    }, 2000);
  }

  private cleanupUnusedMqttProbes(winner: MqttWsClient | null): void {
    if (this.secondBrokerTimer) {
      window.clearTimeout(this.secondBrokerTimer);
      this.secondBrokerTimer = null;
    }
    if (this.joinRetryTimer) {
      window.clearInterval(this.joinRetryTimer);
      this.joinRetryTimer = null;
    }
    for (const client of this.mqttProbes) {
      if (client !== winner) {
        client.close();
      }
    }
    this.mqttProbes = winner ? [winner] : [];
    this.activeMqtt = winner;
  }

  private async handleMqttControlMessage(
    client: MqttWsClient,
    msg: Record<string, unknown>
  ): Promise<void> {
    const root = topicRoot(this.payload);
    const type = String(msg.type || '');

    if (type === 'error') {
      this.cleanupUnusedMqttProbes(null);
      this.callbacks.onError(String(msg.message || 'Lỗi kết nối phiên LocalShare.'));
      return;
    }

    if (type === 'session-joined') {
      if (this.joined || this.dataTransferStarted) return;
      this.joined = true;

      // Close /ws & unused MQTT brokers, while keeping AirCat P2P racing fairly until a DataChannel opens!
      if (this.localWs) {
        try {
          this.localWs.close();
        } catch {
          // ignore
        }
        this.localWs = null;
      }
      this.cleanupUnusedMqttProbes(client);

      this.fileInfo = msg.fileInfo as FileMetadata;
      this.senderDeviceName = String(msg.senderDeviceName || 'Thiết bị gửi');
      this.setupWebRTCPeer((signal) => {
        if (signal.sdp) {
          this.activeMqtt?.publishJson(`${root}/ctrl/to-sender`, {
            type: 'webrtc-answer',
            peerId: this.peerId,
            sdp: signal.sdp,
          });
        } else if (signal.candidate) {
          this.activeMqtt?.publishJson(`${root}/ctrl/to-sender`, {
            type: 'ice',
            peerId: this.peerId,
            candidate: signal.candidate,
          });
        }
      });

      this.callbacks.onStatus({
        status: 'handshaking',
        message: `Đã thấy ${this.senderDeviceName} — đang bắt tay P2P...`,
        fileInfo: this.fileInfo,
        senderDeviceName: this.senderDeviceName,
        bytesTransferred: 0,
        totalBytes: this.fileInfo.size,
        speedBps: 0,
        transportMode: 'webrtc-p2p',
      });
      return;
    }

    if (type === 'webrtc-offer' && this.pc && msg.sdp) {
      try {
        await this.pc.setRemoteDescription(
          new RTCSessionDescription(msg.sdp as RTCSessionDescriptionInit)
        );
        this.remoteDescSet = true;
        for (const cand of this.pendingCandidates) {
          await this.pc.addIceCandidate(new RTCIceCandidate(cand));
        }
        this.pendingCandidates = [];

        const answer = await this.pc.createAnswer();
        await this.pc.setLocalDescription(answer);
        this.activeMqtt?.publishJson(`${root}/ctrl/to-sender`, {
          type: 'webrtc-answer',
          peerId: this.peerId,
          sdp: answer,
        });
      } catch {
        // Ignore if transitioning
      }
      return;
    }

    if (type === 'ice' && this.pc && msg.candidate) {
      const cand = msg.candidate as RTCIceCandidateInit;
      if (this.remoteDescSet) {
        try {
          await this.pc.addIceCandidate(new RTCIceCandidate(cand));
        } catch {
          // ignore
        }
      } else {
        this.pendingCandidates.push(cand);
      }
      return;
    }

    if (type === 'tunnel-meta') {
      if (this.dataTransferStarted || this.closed) return;
      this.dataTransferStarted = true;
      this.cleanupAirCatProbe();
      this.enterTransferPriority();

      try {
        this.pc?.close();
      } catch {
        // ignore
      }
      this.pc = null;
      this.dc = null;
      this.transportMode = 'wss-tunnel';
      this.tunnelChunks.clear();
      this.tunnelBytesReceived = 0;
      this.tunnelCompressed = Boolean(msg.compressed);
      this.tunnelWireSize = Number(msg.wireSize ?? msg.size ?? 0);
      this.tunnelTotalChunks = Number(msg.totalChunks ?? 0);
      this.tunnelMaxSeq = -1;
      this.tunnelHighestContiguous = -1;
      this.tunnelAckCounter = 0;
      this.tunnelCompletedAckSent = false;
      this.tunnelStartTime = performance.now();
      this.lastUiReportTime = 0;

      if (msg.senderDeviceName) {
        this.senderDeviceName = String(msg.senderDeviceName);
      }
      this.fileInfo = {
        name: String(msg.name || this.fileInfo?.name || 'tep-nhan-duoc'),
        size: Number(msg.size ?? this.fileInfo?.size ?? 0),
        mimeType: String(msg.mimeType || this.fileInfo?.mimeType || 'application/octet-stream'),
      };

      const requestedLanes = Math.min(TURBO_TUNNEL_LANES, Math.max(0, Number(msg.turboLanes ?? 0)));
      if (requestedLanes > 0) {
        let readySent = false;
        let connectedLanes = 0;
        const notifyLanesReady = () => {
          if (!readySent && !this.closed && !this.completed) {
            readySent = true;
            this.activeMqtt?.publishJson(`${root}/ctrl/to-sender`, {
              type: 'tunnel-lanes-ready',
              peerId: this.peerId,
            });
          }
        };

        for (let i = 0; i < requestedLanes; i++) {
          const laneTopic = `${root}/data/to-peer/${this.peerId}/lane/${i}`;
          const laneClient = new MqttWsClient(`tr_${i}_${this.peerId}`, [TURBO_MQTT_BROKER]);
          laneClient.setPingPaused(true);
          laneClient.subscribe(laneTopic);
          laneClient.onConnected = () => {
            connectedLanes += 1;
            if (connectedLanes >= Math.min(2, requestedLanes)) {
              notifyLanesReady();
            } else {
              window.setTimeout(() => {
                if (connectedLanes >= 1) notifyLanesReady();
              }, 350);
            }
          };
          laneClient.onMessage = (_t, payloadBytes) => {
            if (this.closed || this.completed) return;
            const frameCopy = new Uint8Array(payloadBytes.length);
            frameCopy.set(payloadBytes);
            const decodedPromise = this.decodeTunnelFrame(frameCopy);
            this.tunnelQueue = this.tunnelQueue.then(async () => {
              const decoded = await decodedPromise;
              if (decoded) this.commitDecodedTunnelFrame(decoded);
            });
          };
          this.turboDataLanes.push(laneClient);
          laneClient.connect();
        }
      }

      this.callbacks.onStatus({
        status: 'transferring',
        message:
          requestedLanes > 0
            ? 'Đang mở 4 luồng nhận tối đa băng thông...'
            : this.tunnelCompressed
            ? 'Đang nhận & giải nén qua đường hầm mã hóa tốc độ cao...'
            : 'Đang nhận tệp qua đường hầm mã hóa 4G/5G...',
        fileInfo: this.fileInfo,
        senderDeviceName: this.senderDeviceName,
        bytesTransferred: 0,
        totalBytes: this.fileInfo.size,
        speedBps: 0,
        transportMode: 'wss-tunnel',
      });
      return;
    }

    if (type === 'tunnel-sync') {
      const upTo =
        typeof msg.upTo === 'number'
          ? msg.upTo
          : typeof msg.windowEnd === 'number'
          ? msg.windowEnd - 1
          : this.tunnelMaxSeq;
      const finalSync = Boolean(msg.finalSync);
      this.sendTunnelAck(upTo, finalSync);
      return;
    }

    if (type === 'tunnel-end') {
      const totalChunks = Number(msg.totalChunks || this.tunnelChunks.size);
      const ordered: ArrayBuffer[] = [];
      for (let i = 0; i < totalChunks; i++) {
        const chunk = this.tunnelChunks.get(i);
        if (chunk) ordered.push(chunk);
      }
      const compressed = Boolean(msg.compressed ?? this.tunnelCompressed);
      await this.finalizeTunnelDownload(ordered, compressed, () => {
        this.activeMqtt?.publishJson(`${root}/ctrl/to-sender`, {
          type: 'transfer-ack',
          peerId: this.peerId,
        });
      });
    }
  }

  private async decodeTunnelFrame(
    rawFrame: Uint8Array
  ): Promise<{ seq: number; data: ArrayBuffer } | null> {
    if (this.completed || this.closed) return null;
    try {
      const aesKey = await this.aesKeyPromise;
      return await unpackEncryptedTunnelFrame(rawFrame, aesKey, this.payload.token);
    } catch {
      return null;
    }
  }

  private sendTunnelAck(checkLimit: number, includeLatestTail: boolean): void {
    const root = topicRoot(this.payload);
    const upper = includeLatestTail ? checkLimit : Math.min(checkLimit, this.tunnelMaxSeq - 10);
    const missing: number[] = [];
    for (let i = this.tunnelHighestContiguous + 1; i <= upper; i++) {
      if (!this.tunnelChunks.has(i)) {
        missing.push(i);
        if (missing.length >= 24) break;
      }
    }
    this.activeMqtt?.publishJson(`${root}/ctrl/to-sender`, {
      type: 'tunnel-ack',
      peerId: this.peerId,
      ackedUpTo: this.tunnelHighestContiguous,
      missing,
    });
  }

  private commitDecodedTunnelFrame(decoded: { seq: number; data: ArrayBuffer }): void {
    if (this.completed || this.closed) return;
    if (this.tunnelChunks.has(decoded.seq)) return;

    this.tunnelChunks.set(decoded.seq, decoded.data);
    this.tunnelBytesReceived += decoded.data.byteLength;
    if (decoded.seq > this.tunnelMaxSeq) this.tunnelMaxSeq = decoded.seq;
    while (this.tunnelChunks.has(this.tunnelHighestContiguous + 1)) {
      this.tunnelHighestContiguous += 1;
    }
    this.tunnelAckCounter += 1;

    const doneAll =
      this.tunnelTotalChunks > 0 && this.tunnelHighestContiguous + 1 >= this.tunnelTotalChunks;
    const firstDone = doneAll && !this.tunnelCompletedAckSent;
    if (firstDone) {
      this.tunnelCompletedAckSent = true;
    }

    if (this.tunnelAckCounter >= 8 || firstDone) {
      this.tunnelAckCounter = 0;
      this.sendTunnelAck(this.tunnelMaxSeq, doneAll);
    }

    const now = performance.now();
    if (this.tunnelStartTime === 0) this.tunnelStartTime = now;
    const wireTotal = this.tunnelWireSize;
    const origTotal = this.fileInfo?.size || wireTotal || this.tunnelBytesReceived;
    const mappedBytes =
      wireTotal > 0 && origTotal > 0
        ? Math.min(origTotal, Math.round((this.tunnelBytesReceived / wireTotal) * origTotal))
        : this.tunnelBytesReceived;

    if (now - this.lastUiReportTime >= UI_REPORT_INTERVAL_MS || firstDone) {
      this.lastUiReportTime = now;
      const elapsedSec = Math.max(0.001, (now - this.tunnelStartTime) / 1000);
      this.callbacks.onStatus({
        status: 'transferring',
        message:
          this.turboDataLanes.length > 0
            ? this.tunnelCompressed
              ? 'Đang nhận 4 luồng + giải nén tối đa băng thông...'
              : 'Đang nhận 4 luồng tối đa băng thông...'
            : this.tunnelCompressed
            ? 'Đang nhận & giải nén qua đường hầm mã hóa tốc độ cao...'
            : 'Đang nhận tệp qua đường hầm mã hóa 4G/5G...',
        fileInfo: this.fileInfo || undefined,
        senderDeviceName: this.senderDeviceName,
        bytesTransferred: mappedBytes,
        totalBytes: origTotal,
        speedBps: mappedBytes / elapsedSec,
        transportMode: 'wss-tunnel',
      });
    }
  }

  private setupWebRTCPeer(
    sendSignal: (sig: { sdp?: RTCSessionDescriptionInit; candidate?: RTCIceCandidateInit }) => void
  ): void {
    const pc = new RTCPeerConnection(RTC_CONFIG);
    this.pc = pc;

    pc.onicecandidate = (ev) => {
      if (ev.candidate && !this.closed) {
        sendSignal({ candidate: ev.candidate.toJSON() });
      }
    };

    pc.ondatachannel = (ev) => {
      const dc = ev.channel;
      this.dc = dc;
      dc.binaryType = 'arraybuffer';

      dc.onopen = () => {
        if (this.dataTransferStarted || this.closed) {
          try {
            dc.close();
          } catch {
            // ignore
          }
          return;
        }
        this.dataTransferStarted = true;
        this.transportMode = 'webrtc-p2p';
        this.cleanupAirCatProbe();
        this.enterTransferPriority();
        this.callbacks.onStatus({
          status: 'p2p-ready',
          message: 'Đã bắt tay P2P trực tiếp — ưu tiên nhận tốc độ tối đa...',
          fileInfo: this.fileInfo || undefined,
          senderDeviceName: this.senderDeviceName,
          bytesTransferred: 0,
          totalBytes: this.fileInfo?.size || 0,
          speedBps: 0,
          transportMode: 'webrtc-p2p',
        });
      };

      dc.onmessage = (mEv) => {
        this.handleWebRTCData(mEv.data, () => {
          if (dc.readyState === 'open') {
            dc.send(JSON.stringify({ type: 'transfer-ack' }));
          }
        });
      };
    };
  }

  private startAirCatProbe(): void {
    if (this.closed || this.dataTransferStarted) return;
    if (this.aircatPeer && !this.aircatPeer.destroyed) return;

    let peer: Peer;
    try {
      peer = new Peer({
        secure: true,
        debug: 0,
        config: RTC_CONFIG,
      });
    } catch {
      return;
    }
    this.aircatPeer = peer;

    const targetId = getAirCatPeerId(this.payload);

    const attemptConnect = () => {
      if (this.closed || this.dataTransferStarted || peer.destroyed || peer.disconnected) return;
      if (this.aircatConn && this.aircatConn.open) return;

      const conn = peer.connect(targetId, {
        serialization: 'raw',
        reliable: true,
        metadata: {
          peerId: this.peerId,
          token: this.payload.token,
          deviceName: detectDeviceLabel(),
        },
      });
      this.aircatConn = conn;

      conn.on('open', () => {
        if (this.closed || this.dataTransferStarted) {
          conn.close();
          return;
        }
        conn.send(
          JSON.stringify({
            type: 'aircat-hello',
            peerId: this.peerId,
            token: this.payload.token,
            deviceName: detectDeviceLabel(),
          })
        );
      });

      conn.on('data', (raw) => {
        if (this.closed) return;

        if (typeof raw === 'string') {
          try {
            const msg = JSON.parse(raw) as Record<string, unknown>;
            const msgType = String(msg.type || '');

            if (msgType === 'error') {
              if (String(msg.code || '') === 'INVALID_TOKEN') {
                this.cleanupUnusedMqttProbes(null);
                this.callbacks.onError(String(msg.message || 'Mã xác thực LocalShare không khớp.'));
              }
              return;
            }

            if (msgType === 'aircat-joined') {
              if (this.dataTransferStarted) {
                conn.close();
                return;
              }
              this.joined = true;
              this.dataTransferStarted = true;
              this.transportMode = 'aircat-p2p';
              this.enterTransferPriority();

              // Close /ws, MQTT probes, and pending MQTT WebRTC PC since AirCat P2P won the race
              if (this.localWs) {
                try {
                  this.localWs.close();
                } catch {
                  // ignore
                }
                this.localWs = null;
              }
              try {
                this.dc?.close();
              } catch {
                // ignore
              }
              try {
                this.pc?.close();
              } catch {
                // ignore
              }
              this.dc = null;
              this.pc = null;
              this.cleanupUnusedMqttProbes(null);
              if (this.aircatRetryTimer) {
                window.clearTimeout(this.aircatRetryTimer);
                this.aircatRetryTimer = null;
              }

              this.fileInfo = msg.fileInfo as FileMetadata;
              this.senderDeviceName = String(msg.senderDeviceName || 'Thiết bị gửi');

              this.callbacks.onStatus({
                status: 'p2p-ready',
                message: `Đã bắt tay AirCat P2P với ${this.senderDeviceName} — đang nhận tốc độ cao...`,
                fileInfo: this.fileInfo,
                senderDeviceName: this.senderDeviceName,
                bytesTransferred: 0,
                totalBytes: this.fileInfo?.size || 0,
                speedBps: 0,
                transportMode: 'aircat-p2p',
              });

              conn.send(
                JSON.stringify({
                  type: 'aircat-ready',
                  peerId: this.peerId,
                  deviceName: detectDeviceLabel(),
                })
              );
              return;
            }
          } catch {
            // Fall through to handleWebRTCData
          }
        }

        if (this.transportMode !== 'aircat-p2p') return;
        this.handleWebRTCData(raw, () => {
          if (conn.open) {
            conn.send(JSON.stringify({ type: 'transfer-ack' }));
          }
        });
      });

      conn.on('error', () => {
        if (!this.dataTransferStarted && !this.closed) {
          scheduleRetry();
        }
      });
    };

    const scheduleRetry = () => {
      if (this.closed || this.dataTransferStarted) return;
      if (this.aircatRetryTimer) window.clearTimeout(this.aircatRetryTimer);
      this.aircatRetryTimer = window.setTimeout(() => {
        attemptConnect();
      }, 2600);
    };

    peer.on('open', () => {
      attemptConnect();
    });

    peer.on('error', () => {
      if (!this.dataTransferStarted && !this.closed) {
        scheduleRetry();
      }
    });
  }

  private cleanupAirCatProbe(): void {
    if (this.aircatRetryTimer) {
      window.clearTimeout(this.aircatRetryTimer);
      this.aircatRetryTimer = null;
    }
    try {
      this.aircatConn?.close();
    } catch {
      // ignore
    }
    this.aircatConn = null;
    try {
      this.aircatPeer?.destroy();
    } catch {
      // ignore
    }
    this.aircatPeer = null;
  }

  private handleWebRTCData(raw: unknown, sendAck: () => void): void {
    if (typeof raw === 'string') {
      try {
        const control = JSON.parse(raw) as {
          type?: string;
          name?: string;
          size?: number;
          mimeType?: string;
          senderDeviceName?: string;
        };
        if (control.type === 'file-meta') {
          this.webrtcChunks = [];
          this.bytesReceived = 0;
          this.startTime = performance.now();
          if (control.senderDeviceName) {
            this.senderDeviceName = control.senderDeviceName;
          }
          this.fileInfo = {
            name: control.name || 'tep-nhan-duoc',
            size: control.size ?? 0,
            mimeType: control.mimeType || 'application/octet-stream',
          };
          this.callbacks.onStatus({
            status: 'transferring',
            message:
              this.transportMode === 'aircat-p2p'
                ? 'Đang nhận tệp qua AirCat P2P...'
                : 'Đang nhận tệp qua LocalShare P2P...',
            fileInfo: this.fileInfo,
            senderDeviceName: this.senderDeviceName,
            bytesTransferred: 0,
            totalBytes: this.fileInfo.size,
            speedBps: 0,
            transportMode: this.transportMode,
          });
        } else if (control.type === 'file-end') {
          this.finalizeDownload(this.webrtcChunks, sendAck);
        }
      } catch {
        // ignore
      }
      return;
    }

    if (raw instanceof ArrayBuffer) {
      this.appendWebRTCChunk(raw);
    } else if (ArrayBuffer.isView(raw)) {
      const copy = new Uint8Array(raw.byteLength);
      copy.set(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength));
      this.appendWebRTCChunk(copy.buffer);
    } else if (raw instanceof Blob) {
      void raw.arrayBuffer().then((buf) => this.appendWebRTCChunk(buf));
    }
  }

  private appendWebRTCChunk(buf: ArrayBuffer): void {
    const now = performance.now();
    if (this.startTime === 0) this.startTime = now;
    this.webrtcChunks.push(buf);
    this.bytesReceived += buf.byteLength;

    const total = this.fileInfo?.size || this.bytesReceived;
    if (now - this.lastUiReportTime >= UI_REPORT_INTERVAL_MS || this.bytesReceived >= total) {
      this.lastUiReportTime = now;
      const elapsedSec = Math.max(0.001, (now - this.startTime) / 1000);
      this.callbacks.onStatus({
        status: 'transferring',
        message:
          this.transportMode === 'aircat-p2p'
            ? 'Đang nhận tối đa qua AirCat P2P...'
            : 'Đang nhận tối đa qua LocalShare P2P...',
        fileInfo: this.fileInfo || undefined,
        senderDeviceName: this.senderDeviceName,
        bytesTransferred: this.bytesReceived,
        totalBytes: total,
        speedBps: this.bytesReceived / elapsedSec,
        transportMode: this.transportMode,
      });
    }
  }

  private finalizeDownload(chunks: ArrayBuffer[], sendAck: () => void): void {
    if (this.completed) return;
    this.completed = true;

    const name = this.fileInfo?.name || 'tep-localshare';
    const mimeType = this.fileInfo?.mimeType || 'application/octet-stream';
    const blob = new Blob(chunks, { type: mimeType });
    this.completeDownloadWithBlob(blob, name, mimeType, sendAck);
  }

  private async finalizeTunnelDownload(
    chunks: ArrayBuffer[],
    compressed: boolean,
    sendAck: () => void
  ): Promise<void> {
    if (this.completed) return;
    this.completed = true;

    const name = this.fileInfo?.name || 'tep-localshare';
    const mimeType = this.fileInfo?.mimeType || 'application/octet-stream';
    const blob = await restoreTunnelBlob(chunks, compressed, mimeType);
    this.completeDownloadWithBlob(blob, name, mimeType, sendAck);
  }

  private completeDownloadWithBlob(
    blob: Blob,
    name: string,
    mimeType: string,
    sendAck: () => void
  ): void {
    const downloadUrl = triggerFileDownload(blob, name);

    try {
      sendAck();
    } catch {
      // ignore
    }

    // Release Turbo lanes, WakeLock & resume idle keepalives ("truyền xong trả lại băng thông")
    this.exitTransferPriority();

    this.callbacks.onStatus({
      status: 'completed',
      message: 'Đã Nhận File',
      fileInfo: this.fileInfo || { name, size: blob.size, mimeType },
      senderDeviceName: this.senderDeviceName,
      bytesTransferred: blob.size,
      totalBytes: blob.size,
      speedBps: 0,
      transportMode: this.transportMode,
    });

    this.callbacks.onCompleted({
      name,
      size: blob.size,
      mimeType,
      blob,
      downloadUrl,
      senderDeviceName: this.senderDeviceName,
      transportMode: this.transportMode,
    });
  }

  close(): void {
    this.closed = true;
    this.exitTransferPriority();
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.wakeListener);
    }
    if (typeof window !== 'undefined') {
      window.removeEventListener('online', this.wakeListener);
    }
    if (this.secondBrokerTimer) {
      window.clearTimeout(this.secondBrokerTimer);
      this.secondBrokerTimer = null;
    }
    if (this.joinRetryTimer) {
      window.clearInterval(this.joinRetryTimer);
      this.joinRetryTimer = null;
    }
    this.cleanupAirCatProbe();
    try {
      this.dc?.close();
    } catch {
      // ignore
    }
    try {
      this.pc?.close();
    } catch {
      // ignore
    }
    this.dc = null;
    this.pc = null;
    for (const client of this.mqttProbes) {
      client.close();
    }
    this.mqttProbes = [];
    this.activeMqtt?.close();
    this.activeMqtt = null;
    this.localWs?.close();
    this.localWs = null;
  }
}
