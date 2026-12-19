/**
 * Croc v10 browser transfer engine (CrocSender & CrocReceiver).
 *
 * Protocol pipeline:
 * 1. Blind Room Rendezvous (SHA-256 hashed room ID; relays never see the QR token)
 *    - Same-origin Node /ws blind relay when available (Cloud Run / self-hosted)
 *    - Dual-broker WSS signaling (HiveMQ + EMQX) with single-broker lock on PAKE reply
 * 2. PAKE Handshake (PBKDF2-SHA256 + ephemeral ECDH P-256 + HMAC-SHA256 + HKDF AES-256-GCM)
 *    - Mutual confirmation tags prevent MITM and mismatched QR tokens
 * 3. Optimal Transport Selection (all frames E2E encrypted with AES-256-GCM):
 *    - Path A: Direct/TURN WebRTC ('croc-p2p' or 'croc-turn') with OpenRelay TURN for Wi-Fi <-> 4G/5G
 *    - Path B: Zero-copy same-origin /ws blind binary relay ('croc-ws-relay', 256 KB frames)
 *    - Path C: Multi-lane blind HiveMQ WSS relay ('croc-wss-relay', up to 4 parallel lanes,
 *              GZIP pre-compression, continuous sliding window, selective-repeat NACK/ACK)
 * 4. Whole-file SHA-256 integrity verification on completion
 */

import {
  PUBLIC_MQTT_BROKERS,
  TURBO_MQTT_BROKER,
  MqttWsClient,
} from './mqttWs';
import {
  computeBlobSha256,
  decryptControlJson,
  deriveCrocRoomId,
  detectDeviceLabel,
  encryptControlJson,
  finishCrocPake,
  getSyncRoomKey,
  packCrocChunkFrame,
  prepareCrocPayload,
  restoreCrocBlob,
  startCrocPake,
  triggerFileDownload,
  unpackCrocChunkFrame,
  type CrocQRPayload,
  type FileMetadata,
  type PakeMessage,
  type PakeSession,
  type PeerProgressState,
  type PeerTransferStatus,
  type ReceivedFileResult,
  type TransportMode,
} from './crocProtocol';
import {
  LOCAL_SEND_HIGH_WATER,
  LOCAL_SEND_LOW_WATER,
  LOCAL_SEND_PROTOCOL,
  LOCAL_SEND_READ_AHEAD_BYTES,
  detectLanNetworkInfo,
  extractIpFromCandidateSdp,
  getLocalSendChunkSize,
  makeLocalSendToken,
  packLocalSendFrame,
  type CandidateSummary,
} from './localSend';

function recordIceCandidate(summary: CandidateSummary, candidateStr?: string): void {
  if (!candidateStr) return;
  const info = extractIpFromCandidateSdp(candidateStr);
  if (!info) return;
  if (info.type === 'host' && !summary.hostIps.includes(info.ip)) {
    summary.hostIps.push(info.ip);
  } else if (info.type === 'srflx' && !summary.srflxIps.includes(info.ip)) {
    summary.srflxIps.push(info.ip);
  }
}

function sendDcCtrl(dc: RTCDataChannel | null | undefined, payload: Record<string, unknown>): boolean {
  if (!dc || dc.readyState !== 'open') return false;
  try {
    dc.send(JSON.stringify({ __lsCtrl: true, ...payload }));
    return true;
  } catch {
    return false;
  }
}

export const CROC_RTC_CONFIG: RTCConfiguration = {
  iceServers: [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' },
    {
      urls: [
        'turn:openrelay.metered.ca:80',
        'turn:openrelay.metered.ca:443',
        'turns:openrelay.metered.ca:443?transport=tcp',
        'turn:a.relay.metered.ca:80',
        'turn:global.relay.metered.ca:443?transport=tcp',
      ],
      username: 'openrelayproject',
      credential: 'openrelayproject',
    },
  ],
  iceCandidatePoolSize: 4,
  bundlePolicy: 'max-bundle',
  rtcpMuxPolicy: 'require',
};

const READ_AHEAD_BYTES = 2 * 1024 * 1024;
const WS_RELAY_CHUNK_BYTES = 256 * 1024;
const WS_HIGH_WATER = 8 * 1024 * 1024;
const WS_LOW_WATER = 2 * 1024 * 1024;
const RTC_HIGH_WATER = 2 * 1024 * 1024;
const RTC_LOW_WATER = 512 * 1024;
const WSS_CHUNK_BYTES = 64 * 1024;
const WSS_TURBO_LANES = 4;
const WSS_WINDOW_SINGLE = 20;
const WSS_WINDOW_MULTI = 48;
const RTC_TIMEOUT_MS = 4200;
const RTC_GRACE_MS = 3200;
const STATIC_HOST_SUFFIX = '.github.io';

type TimerHandle = ReturnType<typeof setTimeout>;
type IntervalHandle = ReturnType<typeof setInterval>;

interface WakeLockSentinelLike {
  release(): Promise<void>;
}

function requestWakeLock(): Promise<WakeLockSentinelLike | null> {
  try {
    const nav = typeof navigator !== 'undefined' ? (navigator as unknown as { wakeLock?: { request(t: string): Promise<WakeLockSentinelLike> } }) : null;
    if (!nav?.wakeLock) return Promise.resolve(null);
    return nav.wakeLock.request('screen').catch(() => null);
  } catch {
    return Promise.resolve(null);
  }
}

function releaseWakeLock(sentinel: WakeLockSentinelLike | null): void {
  if (!sentinel) return;
  try {
    void sentinel.release().catch(() => {});
  } catch {
    // ignore
  }
}

function isStaticHosting(): boolean {
  if (typeof window === 'undefined') return false;
  const host = window.location.hostname || '';
  return host.endsWith(STATIC_HOST_SUFFIX);
}

function getLocalWsUrl(): string | null {
  if (typeof window === 'undefined') return null;
  if (isStaticHosting()) return null;
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/ws`;
}

async function probeLocalRelayAvailable(): Promise<boolean> {
  if (typeof window === 'undefined' || isStaticHosting()) return false;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2200);
  try {
    const res = await fetch('./api/health', {
      method: 'GET',
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!res.ok) return false;
    const ct = res.headers.get('content-type') || '';
    return ct.includes('application/json');
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

function buildPeerBinaryFrame(targetPeerId: string, payload: Uint8Array): Uint8Array<ArrayBuffer> {
  const idBytes = new TextEncoder().encode(targetPeerId);
  const out = new Uint8Array(new ArrayBuffer(1 + idBytes.length + payload.length));
  out[0] = idBytes.length;
  out.set(idBytes, 1);
  out.set(payload, 1 + idBytes.length);
  return out;
}

function makePeerId(prefix = 'p'): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.message === 'TRANSFER_CANCELLED';
}

function getRtcChunkSize(pc: RTCPeerConnection): number {
  const maxMsg = pc.sctp?.maxMessageSize || 65536;
  return Math.max(16 * 1024, Math.min(64 * 1024, maxMsg - 1024));
}

async function waitForBufferDrain(
  getBuffered: () => number,
  lowWater: number,
  isCancelled: () => boolean,
  onWaitEvent?: (cb: () => void) => () => void
): Promise<void> {
  while (getBuffered() > lowWater && !isCancelled()) {
    if (onWaitEvent) {
      await new Promise<void>((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          cleanup();
          resolve();
        };
        const timer = setTimeout(finish, 30);
        const cleanup = onWaitEvent(finish);
      });
    } else {
      await sleep(12);
    }
  }
  if (isCancelled()) throw new Error('TRANSFER_CANCELLED');
}

/**
 * Safely sends a binary frame over an RTCDataChannel with backpressure drainage
 * and transient queue-full retry so mobile/desktop Chromium SCTP never crashes.
 * Returns false only when the DataChannel genuinely closes.
 */
async function safeDcSend(
  dc: RTCDataChannel,
  frame: Uint8Array<ArrayBuffer>,
  highWater: number,
  lowWater: number,
  isCancelled: () => boolean
): Promise<boolean> {
  for (let attempt = 0; attempt < 20; attempt++) {
    if (isCancelled() || dc.readyState !== 'open') return false;

    if (dc.bufferedAmount > highWater) {
      try {
        await waitForBufferDrain(
          () => dc.bufferedAmount,
          lowWater,
          () => isCancelled() || dc.readyState !== 'open',
          (cb) => {
            dc.addEventListener('bufferedamountlow', cb, { once: true });
            return () => dc.removeEventListener('bufferedamountlow', cb);
          }
        );
      } catch {
        return false;
      }
    }

    if (isCancelled() || dc.readyState !== 'open') return false;

    try {
      dc.send(frame);
      return true;
    } catch {
      if (dc.readyState !== 'open' || isCancelled()) return false;
      // Transient SCTP send queue full (OperationError): yield and wait for drain
      await sleep(Math.min(120, 20 + attempt * 15));
    }
  }
  return false;
}

function cloneUint8(src: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(src.length));
  out.set(src);
  return out;
}

class SpeedTracker {
  private windowStart = Date.now();
  private lastBytes = 0;
  private currentBps = 0;

  update(bytes: number): number {
    const now = Date.now();
    const dt = (now - this.windowStart) / 1000;
    if (dt >= 0.35) {
      const rate = (bytes - this.lastBytes) / dt;
      this.currentBps = this.currentBps > 0 ? this.currentBps * 0.55 + rate * 0.45 : rate;
      this.windowStart = now;
      this.lastBytes = bytes;
    }
    return Math.max(0, Math.round(this.currentBps));
  }

  get bps(): number {
    return Math.max(0, Math.round(this.currentBps));
  }
}

export interface CrocSenderCallbacks {
  onRegistered?: () => void;
  onPeerUpdate?: (peers: PeerProgressState[]) => void;
  onError?: (message: string) => void;
}

interface SenderPeerSession {
  peerId: string;
  deviceName: string;
  channelType: 'local-ws' | 'mqtt';
  mqttClient?: MqttWsClient;
  mqttLocked: boolean;
  pake: PakeSession | null;
  aesKey: CryptoKey | null;
  pakeVerified: boolean;
  pc?: RTCPeerConnection;
  dc?: RTCDataChannel;
  transportMode: TransportMode;
  transferStarted: boolean;
  cancelled: boolean;
  done: boolean;
  pendingIceCandidates: RTCIceCandidateInit[];
  localCandidates: CandidateSummary;
  remoteCandidates: CandidateSummary;
  activeWssLanes: number[];
  wssLaneClients: Map<number, MqttWsClient>;
  wssAckedCount: number;
  wssMissingSeqs: number[] | null;
  wssAckWaiter: (() => void) | null;
  speed: SpeedTracker;
  bytesTransferred: number;
  totalBytes: number;
  wakeLock: WakeLockSentinelLike | null;
}

export class CrocSender {
  private file: File;
  private payload: CrocQRPayload;
  private callbacks: CrocSenderCallbacks;
  private deviceName = detectDeviceLabel();
  private fallbackSecret: string;
  private roomId = '';
  private topicRoot = '';
  private fileSha256: string | undefined;
  private shaReadyPromise: Promise<void> = Promise.resolve();
  private started = false;
  private closed = false;
  private registeredEmitted = false;

  private localWs: WebSocket | null = null;
  private localWsConnected = false;
  private localWsReconnectTimer: TimerHandle | null = null;
  private localWsPingTimer: IntervalHandle | null = null;

  private mqttClients: MqttWsClient[] = [];
  private sessions = new Map<string, SenderPeerSession>();
  private peerStates = new Map<string, PeerProgressState>();
  private preparedPayloadPromise: Promise<{ blob: Blob; compressed: boolean }> | null = null;
  private visibilityHandler: (() => void) | null = null;
  private onlineHandler: (() => void) | null = null;

  constructor(file: File, payload: CrocQRPayload, callbacks: CrocSenderCallbacks) {
    this.file = file;
    this.payload = payload;
    this.callbacks = callbacks;
    this.fallbackSecret = `${payload.sessionId}:${payload.token}`;
    this.topicRoot = getSyncRoomKey(payload);
  }

  start(): void {
    if (this.started || this.closed) return;
    this.started = true;
    this.shaReadyPromise = this.initCryptoAndStart();
  }

  private async initCryptoAndStart(): Promise<void> {
    this.roomId = await deriveCrocRoomId(this.payload);
    this.topicRoot = `croc/v10/${this.roomId}`;
    void this.computeShaBackground();

    if (this.closed) return;
    this.bindLifecycleHandlers();
    this.connectMqttBrokers();
    void this.maybeConnectLocalWs();
  }

  private async computeShaBackground(): Promise<void> {
    this.fileSha256 = await computeBlobSha256(this.file);
  }

  private getPreparedPayload(): Promise<{ blob: Blob; compressed: boolean }> {
    if (!this.preparedPayloadPromise) {
      this.preparedPayloadPromise = prepareCrocPayload(this.file);
    }
    return this.preparedPayloadPromise;
  }

  private bindLifecycleHandlers(): void {
    if (typeof document !== 'undefined') {
      this.visibilityHandler = () => {
        if (document.visibilityState === 'visible') this.ensureAlive();
      };
      document.addEventListener('visibilitychange', this.visibilityHandler);
    }
    if (typeof window !== 'undefined') {
      this.onlineHandler = () => this.ensureAlive();
      window.addEventListener('online', this.onlineHandler);
    }
  }

  private ensureAlive(): void {
    if (this.closed) return;
    for (const c of this.mqttClients) {
      c.ensureAlive();
    }
    if (!this.localWs || this.localWs.readyState === WebSocket.CLOSED) {
      void this.maybeConnectLocalWs();
    }
  }

  private emitRegistered(): void {
    if (this.registeredEmitted || this.closed) return;
    this.registeredEmitted = true;
    this.callbacks.onRegistered?.();
  }

  private updatePeer(
    session: SenderPeerSession,
    status: PeerTransferStatus,
    message?: string
  ): void {
    this.peerStates.set(session.peerId, {
      peerId: session.peerId,
      deviceName: session.deviceName,
      status,
      transportMode: session.transportMode,
      bytesTransferred: session.bytesTransferred,
      totalBytes: session.totalBytes || this.file.size,
      speedBps: session.speed.bps,
      message,
    });
    this.callbacks.onPeerUpdate?.(Array.from(this.peerStates.values()));
  }

  private async maybeConnectLocalWs(): Promise<void> {
    if (this.closed) return;
    const wsUrl = getLocalWsUrl();
    if (!wsUrl) return;
    const available = await probeLocalRelayAvailable();
    if (!available || this.closed) return;

    try {
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      this.localWs = ws;

      ws.onopen = () => {
        if (this.closed) {
          ws.close();
          return;
        }
        this.localWsConnected = true;
        ws.send(
          JSON.stringify({
            type: 'croc-register',
            roomId: this.roomId,
            deviceName: this.deviceName,
          })
        );
        if (this.localWsPingTimer) clearInterval(this.localWsPingTimer);
        this.localWsPingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 20000);
      };

      ws.onmessage = (event) => {
        if (this.closed || typeof event.data !== 'string') return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(event.data) as Record<string, unknown>;
        } catch {
          return;
        }
        void this.handleLocalWsMessage(msg);
      };

      ws.onclose = () => {
        this.localWsConnected = false;
        if (this.localWsPingTimer) {
          clearInterval(this.localWsPingTimer);
          this.localWsPingTimer = null;
        }
        if (!this.closed) {
          if (this.localWsReconnectTimer) clearTimeout(this.localWsReconnectTimer);
          this.localWsReconnectTimer = setTimeout(() => {
            void this.maybeConnectLocalWs();
          }, 2500);
        }
      };
    } catch {
      // Static or relay blocked; WSS fallback remains active
    }
  }

  private connectMqttBrokers(): void {
    const toSenderTopic = `${this.topicRoot}/to-sender`;
    for (const brokerUrl of PUBLIC_MQTT_BROKERS) {
      const client = new MqttWsClient('croc_s', [brokerUrl]);
      client.onConnected = () => {
        client.subscribe(toSenderTopic);
        this.emitRegistered();
      };
      client.onMessage = (_topic, bytes) => {
        if (this.closed) return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
        } catch {
          return;
        }
        void this.handleMqttMessage(client, msg);
      };
      client.connect();
      this.mqttClients.push(client);
    }
  }

  private createSession(
    peerId: string,
    deviceName: string,
    channelType: 'local-ws' | 'mqtt',
    mqttClient?: MqttWsClient
  ): SenderPeerSession {
    const session: SenderPeerSession = {
      peerId,
      deviceName,
      channelType,
      mqttClient,
      mqttLocked: false,
      pake: null,
      aesKey: null,
      pakeVerified: false,
      transportMode: channelType === 'local-ws' ? 'croc-ws-relay' : 'croc-wss-relay',
      transferStarted: false,
      cancelled: false,
      done: false,
      pendingIceCandidates: [],
      localCandidates: { hostIps: [], srflxIps: [] },
      remoteCandidates: { hostIps: [], srflxIps: [] },
      activeWssLanes: [0],
      wssLaneClients: new Map(),
      wssAckedCount: 0,
      wssMissingSeqs: null,
      wssAckWaiter: null,
      speed: new SpeedTracker(),
      bytesTransferred: 0,
      totalBytes: this.file.size,
      wakeLock: null,
    };
    this.sessions.set(peerId, session);
    return session;
  }

  private sendRawCtrl(
    session: SenderPeerSession,
    ctrl: Record<string, unknown>,
    preferredClient?: MqttWsClient
  ): void {
    if (session.channelType === 'local-ws') {
      if (this.localWs && this.localWs.readyState === WebSocket.OPEN) {
        this.localWs.send(
          JSON.stringify({
            type: 'croc-ctrl',
            roomId: this.roomId,
            targetPeerId: session.peerId,
            ctrl,
          })
        );
      }
      return;
    }
    const client = session.mqttLocked
      ? session.mqttClient
      : preferredClient || session.mqttClient;
    if (client && client.isConnected) {
      client.publishJson(`${this.topicRoot}/to-peer/${session.peerId}`, ctrl);
    }
  }

  private async sendEncryptedCtrl(
    session: SenderPeerSession,
    payload: Record<string, unknown>
  ): Promise<void> {
    const enc = await encryptControlJson(payload, session.aesKey, this.fallbackSecret);
    this.sendRawCtrl(session, { type: 'enc', d: enc });
  }

  private async handleLocalWsMessage(msg: Record<string, unknown>): Promise<void> {
    const type = typeof msg.type === 'string' ? msg.type : '';
    if (type === 'croc-registered') {
      this.emitRegistered();
      return;
    }
    if (type === 'croc-peer-joined') {
      const peerId = String(msg.peerId || '');
      const deviceName = String(msg.deviceName || 'Thiết bị nhận');
      if (!peerId) return;
      const session = this.createSession(peerId, deviceName, 'local-ws');
      await this.initiatePake(session);
      return;
    }
    if (type === 'croc-peer-left') {
      const peerId = String(msg.peerId || '');
      const session = this.sessions.get(peerId);
      if (session && !session.done) {
        this.teardownSession(session);
        this.updatePeer(session, 'error', 'Thiết bị nhận đã ngắt kết nối.');
      }
      return;
    }
    if (type === 'croc-ctrl') {
      const fromPeerId = String(msg.fromPeerId || '');
      const ctrl = msg.ctrl as Record<string, unknown> | undefined;
      const session = this.sessions.get(fromPeerId);
      if (!session || !ctrl) return;
      await this.handlePeerCtrl(session, ctrl);
    }
  }

  private async handleMqttMessage(
    client: MqttWsClient,
    msg: Record<string, unknown>
  ): Promise<void> {
    const type = typeof msg.type === 'string' ? msg.type : '';
    const peerId = typeof msg.peerId === 'string' ? msg.peerId : '';
    if (!peerId) return;

    if (type === 'croc-hello') {
      const deviceName = typeof msg.deviceName === 'string' ? msg.deviceName : 'Thiết bị nhận';
      let session = this.sessions.get(peerId);
      if (!session) {
        session = this.createSession(peerId, deviceName, 'mqtt', client);
        await this.initiatePake(session, client);
      } else if (!session.pakeVerified && !session.mqttLocked && session.pake) {
        // Re-announce PAKE init on this broker in case the receiver arrived via backup broker
        this.sendRawCtrl(
          session,
          {
            type: 'pake-init',
            senderDeviceName: this.deviceName,
            pake: { pub: session.pake.publicKeyB64, mac: session.pake.macB64 } satisfies PakeMessage,
          },
          client
        );
      }
      return;
    }

    const session = this.sessions.get(peerId);
    if (!session) return;

    // Lock strictly to the broker on which the receiver sent its PAKE reply (prevents split-brain)
    if (type === 'pake-reply' && !session.mqttLocked) {
      session.mqttClient = client;
      session.mqttLocked = true;
    } else if (session.mqttLocked && session.mqttClient !== client) {
      return;
    }

    await this.handlePeerCtrl(session, msg);
  }

  private async initiatePake(
    session: SenderPeerSession,
    preferredClient?: MqttWsClient
  ): Promise<void> {
    this.updatePeer(session, 'handshaking', 'Đang bắt tay khóa PAKE (Croc)...');
    const pake = await startCrocPake(this.payload, this.roomId, 'sender');
    session.pake = pake;

    this.sendRawCtrl(
      session,
      {
        type: 'pake-init',
        senderDeviceName: this.deviceName,
        pake: pake ? ({ pub: pake.publicKeyB64, mac: pake.macB64 } satisfies PakeMessage) : null,
      },
      preferredClient
    );
  }

  private async handlePeerCtrl(
    session: SenderPeerSession,
    msg: Record<string, unknown>
  ): Promise<void> {
    if (session.cancelled) return;
    const type = typeof msg.type === 'string' ? msg.type : '';

    if (type === 'pake-reply') {
      if (session.pakeVerified) return;
      const peerPake = msg.pake as PakeMessage | null | undefined;
      if (session.pake && peerPake) {
        const result = await finishCrocPake(session.pake, peerPake, 'receiver', this.roomId);
        if (!result) {
          this.sendRawCtrl(session, { type: 'pake-error', message: 'Mã khóa Croc không khớp.' });
          this.teardownSession(session);
          this.updatePeer(session, 'error', 'Xác thực mã khóa Croc thất bại.');
          return;
        }
        session.aesKey = result.aesKey;
        session.pakeVerified = true;
        this.sendRawCtrl(session, { type: 'pake-confirm', tag: result.confirmTag });
      } else if (!session.pake) {
        // Non-secure HTTP fallback without WebCrypto
        session.pakeVerified = true;
        this.sendRawCtrl(session, { type: 'pake-confirm', tag: 'fallback' });
      } else {
        this.teardownSession(session);
        this.updatePeer(session, 'error', 'Thiếu khóa PAKE từ thiết bị nhận.');
        return;
      }

      // Send encrypted file metadata (with SHA-256 when ready)
      await this.shaReadyPromise.catch(() => {});
      const sha = this.fileSha256 ?? (await computeBlobSha256(this.file));
      this.fileSha256 = sha;

      await this.sendEncryptedCtrl(session, {
        type: 'file-meta',
        fileInfo: {
          name: this.file.name,
          size: this.file.size,
          mimeType: this.file.type || 'application/octet-stream',
          sha256: sha,
        } satisfies FileMetadata,
        senderDeviceName: this.deviceName,
      });

      this.updatePeer(session, 'handshaking', 'Đang mở kênh P2P/TURN bảo mật...');
      await this.startRtcOffer(session);
      return;
    }

    if (type === 'enc' && typeof msg.d === 'string') {
      const inner = await decryptControlJson(msg.d, session.aesKey, this.fallbackSecret);
      if (!inner) return;
      await this.handleEncryptedCtrl(session, inner);
      return;
    }

    if (type === 'cancel') {
      this.teardownSession(session);
      this.updatePeer(session, 'error', 'Thiết bị nhận đã hủy.');
    }
  }

  private async startRtcOffer(session: SenderPeerSession): Promise<void> {
    if (typeof RTCPeerConnection === 'undefined') return;
    try {
      const pc = new RTCPeerConnection(CROC_RTC_CONFIG);
      session.pc = pc;

      const dc = pc.createDataChannel('croc-data', { ordered: true });
      dc.binaryType = 'arraybuffer';
      session.dc = dc;

      pc.onicecandidate = (ev) => {
        if (ev.candidate && !session.cancelled && !session.transferStarted) {
          recordIceCandidate(session.localCandidates, ev.candidate.candidate);
          void this.sendEncryptedCtrl(session, {
            type: 'rtc-ice',
            candidate: ev.candidate.toJSON(),
          });
        }
      };

      dc.onmessage = (ev) => {
        if (session.cancelled || typeof ev.data !== 'string') return;
        try {
          const parsed = JSON.parse(ev.data) as Record<string, unknown>;
          if (parsed.__lsCtrl === true) {
            void this.handleEncryptedCtrl(session, parsed);
          }
        } catch {
          // ignore non-control text
        }
      };

      dc.onopen = async () => {
        if (session.cancelled || session.transferStarted) return;
        const det = await detectLanNetworkInfo(
          pc,
          session.localCandidates,
          session.remoteCandidates
        );
        session.transportMode = det.mode;
        this.updatePeer(
          session,
          'p2p-ready',
          det.mode === 'localsend-lan'
            ? 'Cùng mạng gia đình — đã nối LocalSend LAN!'
            : det.mode === 'croc-turn'
            ? 'Đã kết nối Croc TURN P2P'
            : 'Đã kết nối Croc P2P trực tiếp'
        );
        sendDcCtrl(dc, { type: 'rtc-open', mode: det.mode });
      };

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await this.sendEncryptedCtrl(session, {
        type: 'rtc-offer',
        sdp: offer,
      });
    } catch {
      // Fallback relays remain ready if WebRTC creation fails
    }
  }

  private async handleEncryptedCtrl(
    session: SenderPeerSession,
    msg: Record<string, unknown>
  ): Promise<void> {
    const type = typeof msg.type === 'string' ? msg.type : '';

    if (type === 'rtc-answer' && session.pc) {
      try {
        await session.pc.setRemoteDescription(new RTCSessionDescription(msg.sdp as RTCSessionDescriptionInit));
        for (const cand of session.pendingIceCandidates.splice(0)) {
          await session.pc.addIceCandidate(new RTCIceCandidate(cand)).catch(() => {});
        }
      } catch {
        // ignore
      }
      return;
    }

    if (type === 'rtc-ice' && msg.candidate && session.pc) {
      const cand = msg.candidate as RTCIceCandidateInit;
      recordIceCandidate(session.remoteCandidates, cand.candidate);
      if (session.pc.remoteDescription) {
        await session.pc.addIceCandidate(new RTCIceCandidate(cand)).catch(() => {});
      } else {
        session.pendingIceCandidates.push(cand);
      }
      return;
    }

    if (type === 'localsend-prepare-upload') {
      if (session.transferStarted || !session.dc || session.dc.readyState !== 'open') return;
      // Never downgrade an explicit TURN relay into LocalSend LAN
      if (session.transportMode !== 'croc-turn') {
        session.transportMode = 'localsend-lan';
      }
      session.transferStarted = true;
      if (session.transportMode === 'localsend-lan') {
        void this.streamOverLocalSendLan(session);
      } else {
        void this.streamOverRtc(session);
      }
      return;
    }

    if (type === 'start-rtc') {
      if (session.transferStarted || !session.dc || session.dc.readyState !== 'open') return;
      session.transferStarted = true;
      if (session.transportMode === 'localsend-lan') {
        void this.streamOverLocalSendLan(session);
      } else {
        void this.streamOverRtc(session);
      }
      return;
    }

    if (type === 'start-ws-relay' && session.channelType === 'local-ws') {
      if (session.transferStarted) return;
      session.transferStarted = true;
      session.transportMode = 'croc-ws-relay';
      this.closePeerRtc(session);
      void this.streamOverLocalWs(session);
      return;
    }

    if (type === 'start-wss-relay') {
      if (session.transferStarted) return;
      session.transferStarted = true;
      session.transportMode = 'croc-wss-relay';
      this.closePeerRtc(session);
      const lanes = Array.isArray(msg.lanes)
        ? msg.lanes.filter((n): n is number => typeof n === 'number' && n >= 0 && n < WSS_TURBO_LANES)
        : [0];
      session.activeWssLanes = lanes.length > 0 ? Array.from(new Set(lanes)) : [0];
      void this.streamOverMqttWss(session);
      return;
    }

    if (type === 'wss-ack') {
      if (typeof msg.acked === 'number') {
        session.wssAckedCount = Math.max(session.wssAckedCount, msg.acked);
      }
      if (Array.isArray(msg.missing)) {
        session.wssMissingSeqs = msg.missing.filter((n): n is number => typeof n === 'number');
      }
      if (session.wssAckWaiter) {
        const w = session.wssAckWaiter;
        session.wssAckWaiter = null;
        w();
      }
      return;
    }

    if (type === 'done') {
      session.done = true;
      session.bytesTransferred = this.file.size;
      session.totalBytes = this.file.size;
      this.updatePeer(session, 'completed', 'Đã Gửi Xong');
      this.releasePeerResources(session);
      return;
    }

    if (type === 'error') {
      const errMsg = typeof msg.message === 'string' ? msg.message : 'Lỗi phía thiết bị nhận.';
      this.teardownSession(session);
      this.updatePeer(session, 'error', errMsg);
    }
  }

  private async triggerMidTransferFallback(session: SenderPeerSession): Promise<void> {
    if (session.cancelled || session.done) return;
    this.closePeerRtc(session);
    session.transferStarted = false;
    session.wssAckedCount = 0;
    session.wssMissingSeqs = null;
    session.bytesTransferred = 0;
    this.updatePeer(
      session,
      'handshaking',
      'Kênh LAN bị gián đoạn, tự động chuyển sang Croc bảo mật...'
    );
    await this.sendEncryptedCtrl(session, { type: 'fallback-relay' });
  }

  private async streamOverLocalSendLan(session: SenderPeerSession): Promise<void> {
    const dc = session.dc;
    const pc = session.pc;
    if (!dc || !pc) return;
    session.wakeLock = await requestWakeLock();
    dc.bufferedAmountLowThreshold = LOCAL_SEND_LOW_WATER;

    try {
      const chunkSize = getLocalSendChunkSize(pc);
      const totalBytes = this.file.size;
      const totalChunks = totalBytes === 0 ? 0 : Math.ceil(totalBytes / chunkSize);

      sendDcCtrl(dc, {
        type: 'transfer-begin',
        protocol: LOCAL_SEND_PROTOCOL,
        transportMode: 'localsend-lan',
        compressed: false,
        chunkSize,
        totalBytes,
        totalChunks,
        originalSize: totalBytes,
      });

      this.updatePeer(
        session,
        'transferring',
        'Đang gửi tốc độ tối đa qua LocalSend LAN...'
      );

      // Align read-ahead slice to an exact integer multiple of chunkSize
      // so every block boundary never creates an extra partial chunk that truncates the file!
      const readAheadBytes =
        Math.max(1, Math.floor(LOCAL_SEND_READ_AHEAD_BYTES / chunkSize)) * chunkSize;

      let seq = 0;
      let offset = 0;
      let nextReadPromise: Promise<ArrayBuffer> | null =
        totalBytes > 0
          ? this.file.slice(0, Math.min(readAheadBytes, totalBytes)).arrayBuffer()
          : null;

      while (offset < totalBytes && !session.cancelled && !session.done) {
        const sliceEnd = Math.min(offset + readAheadBytes, totalBytes);
        const buf = await (nextReadPromise ?? this.file.slice(offset, sliceEnd).arrayBuffer());
        nextReadPromise =
          sliceEnd < totalBytes
            ? this.file
                .slice(sliceEnd, Math.min(sliceEnd + readAheadBytes, totalBytes))
                .arrayBuffer()
            : null;

        const block = new Uint8Array(buf);
        let pos = 0;
        while (pos < block.length && !session.cancelled && !session.done) {
          const end = Math.min(pos + chunkSize, block.length);
          const plain = block.subarray(pos, end);
          const frame = packLocalSendFrame(seq, plain);

          const sent = await safeDcSend(
            dc,
            frame,
            LOCAL_SEND_HIGH_WATER,
            LOCAL_SEND_LOW_WATER,
            () => session.cancelled || session.done
          );
          if (!sent) {
            if (session.done || session.bytesTransferred >= totalBytes || session.cancelled) {
              return;
            }
            // Seamlessly switch to Croc relay instead of failing the user's transfer
            await this.triggerMidTransferFallback(session);
            return;
          }

          seq += 1;
          pos = end;
          session.bytesTransferred = Math.min(totalBytes, offset + pos);
          session.speed.update(session.bytesTransferred);
          if (seq % 12 === 0 || session.bytesTransferred === totalBytes) {
            this.updatePeer(
              session,
              'transferring',
              'Đang gửi tốc độ tối đa qua LocalSend LAN...'
            );
            // Keep mobile Safari/Chrome event loop responsive under heavy LAN throughput
            await sleep(0);
          }
        }
        offset = sliceEnd;
      }

      if (session.cancelled || session.done) return;
      if (!sendDcCtrl(dc, { type: 'transfer-end', totalChunks })) {
        await this.sendEncryptedCtrl(session, { type: 'transfer-end', totalChunks });
      }
    } catch (err) {
      if (!isAbortError(err) && !session.cancelled && !session.done) {
        if (session.bytesTransferred >= this.file.size) return;
        await this.triggerMidTransferFallback(session);
      }
    } finally {
      releaseWakeLock(session.wakeLock);
      session.wakeLock = null;
    }
  }

  private async streamOverRtc(session: SenderPeerSession): Promise<void> {
    const dc = session.dc;
    const pc = session.pc;
    if (!dc || !pc) return;
    session.wakeLock = await requestWakeLock();
    dc.bufferedAmountLowThreshold = RTC_LOW_WATER;

    try {
      const chunkSize = getRtcChunkSize(pc);
      const totalBytes = this.file.size;
      const totalChunks = totalBytes === 0 ? 0 : Math.ceil(totalBytes / chunkSize);

      if (
        !sendDcCtrl(dc, {
          type: 'transfer-begin',
          transportMode: session.transportMode,
          compressed: false,
          chunkSize,
          totalBytes,
          totalChunks,
          originalSize: totalBytes,
        })
      ) {
        await this.sendEncryptedCtrl(session, {
          type: 'transfer-begin',
          transportMode: session.transportMode,
          compressed: false,
          chunkSize,
          totalBytes,
          totalChunks,
          originalSize: totalBytes,
        });
      }

      this.updatePeer(session, 'transferring', 'Đang gửi dữ liệu bảo mật Croc...');

      // Align read-ahead slice to an exact integer multiple of chunkSize
      const readAheadBytes =
        Math.max(1, Math.floor(READ_AHEAD_BYTES / chunkSize)) * chunkSize;

      let seq = 0;
      let offset = 0;
      let nextReadPromise: Promise<ArrayBuffer> | null =
        totalBytes > 0 ? this.file.slice(0, Math.min(readAheadBytes, totalBytes)).arrayBuffer() : null;

      while (offset < totalBytes && !session.cancelled && !session.done) {
        const sliceEnd = Math.min(offset + readAheadBytes, totalBytes);
        const buf = await (nextReadPromise ?? this.file.slice(offset, sliceEnd).arrayBuffer());
        nextReadPromise =
          sliceEnd < totalBytes
            ? this.file.slice(sliceEnd, Math.min(sliceEnd + readAheadBytes, totalBytes)).arrayBuffer()
            : null;

        const block = new Uint8Array(buf);
        let pos = 0;
        while (pos < block.length && !session.cancelled && !session.done) {
          const end = Math.min(pos + chunkSize, block.length);
          const plain = block.subarray(pos, end);
          const frame = await packCrocChunkFrame(seq, plain, session.aesKey, this.fallbackSecret);

          const sent = await safeDcSend(
            dc,
            frame,
            RTC_HIGH_WATER,
            RTC_LOW_WATER,
            () => session.cancelled || session.done
          );
          if (!sent) {
            if (session.done || session.bytesTransferred >= totalBytes || session.cancelled) {
              return;
            }
            await this.triggerMidTransferFallback(session);
            return;
          }

          seq += 1;
          pos = end;
          session.bytesTransferred = Math.min(totalBytes, offset + pos);
          session.speed.update(session.bytesTransferred);
          if (seq % 8 === 0 || session.bytesTransferred === totalBytes) {
            this.updatePeer(session, 'transferring', 'Đang gửi dữ liệu bảo mật Croc...');
          }
        }
        offset = sliceEnd;
      }

      if (session.cancelled || session.done) return;
      if (!sendDcCtrl(dc, { type: 'transfer-end', totalChunks })) {
        await this.sendEncryptedCtrl(session, { type: 'transfer-end', totalChunks });
      }
    } catch (err) {
      if (!isAbortError(err) && !session.cancelled && !session.done) {
        if (session.bytesTransferred >= this.file.size) return;
        await this.triggerMidTransferFallback(session);
      }
    } finally {
      releaseWakeLock(session.wakeLock);
      session.wakeLock = null;
    }
  }

  private async streamOverLocalWs(session: SenderPeerSession): Promise<void> {
    const ws = this.localWs;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      this.updatePeer(session, 'error', 'Kết nối máy chủ chuyển tiếp đã đóng.');
      return;
    }

    session.wakeLock = await requestWakeLock();
    try {
      const { blob, compressed } = await this.getPreparedPayload();
      const totalBytes = blob.size;
      const chunkSize = WS_RELAY_CHUNK_BYTES;
      const totalChunks = totalBytes === 0 ? 0 : Math.ceil(totalBytes / chunkSize);

      await this.sendEncryptedCtrl(session, {
        type: 'transfer-begin',
        transportMode: 'croc-ws-relay',
        compressed,
        chunkSize,
        totalBytes,
        totalChunks,
        originalSize: this.file.size,
      });

      this.updatePeer(session, 'transferring', 'Đang gửi qua đường hầm Croc...');

      let seq = 0;
      let offset = 0;
      let nextReadPromise: Promise<ArrayBuffer> | null =
        totalBytes > 0 ? blob.slice(0, Math.min(READ_AHEAD_BYTES, totalBytes)).arrayBuffer() : null;

      while (offset < totalBytes && !session.cancelled) {
        const sliceEnd = Math.min(offset + READ_AHEAD_BYTES, totalBytes);
        const buf = await (nextReadPromise ?? blob.slice(offset, sliceEnd).arrayBuffer());
        nextReadPromise =
          sliceEnd < totalBytes
            ? blob.slice(sliceEnd, Math.min(sliceEnd + READ_AHEAD_BYTES, totalBytes)).arrayBuffer()
            : null;

        const block = new Uint8Array(buf);
        let pos = 0;
        while (pos < block.length && !session.cancelled) {
          const end = Math.min(pos + chunkSize, block.length);
          const plain = block.subarray(pos, end);
          const frame = await packCrocChunkFrame(seq, plain, session.aesKey, this.fallbackSecret);

          await waitForBufferDrain(
            () => ws.bufferedAmount,
            WS_HIGH_WATER,
            () => session.cancelled || ws.readyState !== WebSocket.OPEN
          );

          ws.send(buildPeerBinaryFrame(session.peerId, frame));
          seq += 1;
          pos = end;
          const wireSent = offset + pos;
          session.bytesTransferred =
            totalBytes > 0 ? Math.min(this.file.size, Math.round((wireSent / totalBytes) * this.file.size)) : this.file.size;
          session.speed.update(session.bytesTransferred);
          this.updatePeer(session, 'transferring', 'Đang gửi qua đường hầm Croc...');
        }
        offset = sliceEnd;
      }

      if (session.cancelled) return;
      await this.sendEncryptedCtrl(session, { type: 'transfer-end', totalChunks });
    } catch (err) {
      if (!isAbortError(err) && !session.cancelled) {
        this.teardownSession(session);
        this.updatePeer(session, 'error', 'Mất kết nối đường hầm Croc.');
      }
    } finally {
      releaseWakeLock(session.wakeLock);
      session.wakeLock = null;
    }
  }

  private async openSenderWssLanes(
    session: SenderPeerSession
  ): Promise<Array<{ id: number; client: MqttWsClient }>> {
    const mainClient = session.mqttClient;
    if (!mainClient) return [];

    // Only spin up extra parallel lanes when the primary broker is HiveMQ (fast binary broker)
    const canMultiLane =
      mainClient.currentBrokerUrl === TURBO_MQTT_BROKER && session.activeWssLanes.length > 1;
    if (!canMultiLane) {
      return [{ id: 0, client: mainClient }];
    }

    const extraLaneIds = session.activeWssLanes.filter((id) => id !== 0);
    const opened: Array<{ id: number; client: MqttWsClient }> = [{ id: 0, client: mainClient }];

    await Promise.all(
      extraLaneIds.map(
        (laneId) =>
          new Promise<void>((resolve) => {
            const c = new MqttWsClient(`croc_sl${laneId}`, [TURBO_MQTT_BROKER]);
            let settled = false;
            const done = () => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              resolve();
            };
            const timer = setTimeout(() => {
              c.close();
              done();
            }, 3000);

            c.onConnected = () => {
              if (session.cancelled || session.done) {
                c.close();
                done();
                return;
              }
              c.setPingPaused(true);
              session.wssLaneClients.set(laneId, c);
              opened.push({ id: laneId, client: c });
              done();
            };
            c.onFatalError = () => done();
            c.connect();
          })
      )
    );

    mainClient.setPingPaused(true);
    return opened;
  }

  private async streamOverMqttWss(session: SenderPeerSession): Promise<void> {
    if (!session.mqttClient) {
      this.updatePeer(session, 'error', 'Không có kết nối WSS chuyển tiếp.');
      return;
    }

    session.wakeLock = await requestWakeLock();
    let lanes: Array<{ id: number; client: MqttWsClient }> = [{ id: 0, client: session.mqttClient }];

    try {
      const [{ blob, compressed }, readyLanes] = await Promise.all([
        this.getPreparedPayload(),
        this.openSenderWssLanes(session),
      ]);
      if (session.cancelled) return;
      lanes = readyLanes.length > 0 ? readyLanes : [{ id: 0, client: session.mqttClient }];
      const windowSize = lanes.length >= 2 ? WSS_WINDOW_MULTI : WSS_WINDOW_SINGLE;

      const totalBytes = blob.size;
      const chunkSize = WSS_CHUNK_BYTES;
      const totalChunks = totalBytes === 0 ? 0 : Math.ceil(totalBytes / chunkSize);

      await this.sendEncryptedCtrl(session, {
        type: 'transfer-begin',
        transportMode: 'croc-wss-relay',
        compressed,
        chunkSize,
        totalBytes,
        totalChunks,
        originalSize: this.file.size,
      });

      this.updatePeer(
        session,
        'transferring',
        lanes.length >= 2
          ? `Đang truyền Croc WSS (${lanes.length} luồng mã hóa)...`
          : 'Đang truyền Croc WSS mã hóa...'
      );

      const readChunk = async (seq: number): Promise<Uint8Array> => {
        const start = seq * chunkSize;
        const end = Math.min(start + chunkSize, totalBytes);
        return new Uint8Array(await blob.slice(start, end).arrayBuffer());
      };

      const sendChunk = async (seq: number, rrIndex: number): Promise<void> => {
        const plain = await readChunk(seq);
        const frame = await packCrocChunkFrame(seq, plain, session.aesKey, this.fallbackSecret);
        // Pick least-buffered lane
        let laneIdx = rrIndex % lanes.length;
        let minBuf = lanes[laneIdx].client.bufferedAmount;
        for (let i = 0; i < lanes.length; i++) {
          if (lanes[i].client.bufferedAmount < minBuf) {
            minBuf = lanes[i].client.bufferedAmount;
            laneIdx = i;
          }
        }
        const selected = lanes[laneIdx];
        await waitForBufferDrain(
          () => selected.client.bufferedAmount,
          WS_LOW_WATER,
          () => session.cancelled
        );
        selected.client.publishBinary(`${this.topicRoot}/bin/${session.peerId}/${selected.id}`, frame);
      };

      // Continuous sliding-window pipeline with pre-encryption lookahead
      let nextSeq = 0;
      const inFlight: Promise<void>[] = [];
      const maxConcurrent = Math.min(8, lanes.length * 2);

      while (nextSeq < totalChunks && !session.cancelled) {
        while (nextSeq - session.wssAckedCount >= windowSize && !session.cancelled) {
          await new Promise<void>((resolve) => {
            const timer = setTimeout(resolve, 180);
            session.wssAckWaiter = () => {
              clearTimeout(timer);
              resolve();
            };
          });
        }
        if (session.cancelled) break;

        const seq = nextSeq++;
        const p = sendChunk(seq, seq).finally(() => {
          const idx = inFlight.indexOf(p);
          if (idx !== -1) inFlight.splice(idx, 1);
        });
        inFlight.push(p);

        const wireSent = Math.min(totalBytes, nextSeq * chunkSize);
        session.bytesTransferred =
          totalBytes > 0 ? Math.min(this.file.size, Math.round((wireSent / totalBytes) * this.file.size)) : this.file.size;
        session.speed.update(session.bytesTransferred);
        if (seq % 3 === 0 || nextSeq === totalChunks) {
          this.updatePeer(
            session,
            'transferring',
            lanes.length >= 2
              ? `Đang truyền Croc WSS (${lanes.length} luồng mã hóa)...`
              : 'Đang truyền Croc WSS mã hóa...'
          );
        }

        if (inFlight.length >= maxConcurrent) {
          await Promise.race(inFlight);
        }
      }

      await Promise.all(inFlight);
      if (session.cancelled) return;

      // Selective-repeat repair loop for any missing packets
      let retries = 0;
      while (!session.done && !session.cancelled && retries < 24) {
        session.wssMissingSeqs = null;
        await this.sendEncryptedCtrl(session, { type: 'transfer-end', totalChunks });

        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, 1500);
          session.wssAckWaiter = () => {
            clearTimeout(timer);
            resolve();
          };
        });

        if (session.done || session.cancelled) break;
        const missing = session.wssMissingSeqs as number[] | null;
        if (missing && missing.length > 0) {
          for (let i = 0; i < missing.length && !session.cancelled; i++) {
            await sendChunk(missing[i], i);
          }
          retries += 1;
        } else {
          retries += 1;
        }
      }
    } catch (err) {
      if (!isAbortError(err) && !session.cancelled) {
        this.teardownSession(session);
        this.updatePeer(session, 'error', 'Lỗi truyền tệp qua Croc WSS.');
      }
    } finally {
      session.mqttClient?.setPingPaused(false);
      this.closeExtraSenderLanes(session);
      releaseWakeLock(session.wakeLock);
      session.wakeLock = null;
    }
  }

  private closeExtraSenderLanes(session: SenderPeerSession): void {
    for (const c of session.wssLaneClients.values()) {
      c.close();
    }
    session.wssLaneClients.clear();
  }

  private closePeerRtc(session: SenderPeerSession): void {
    if (session.dc) {
      try {
        session.dc.close();
      } catch {
        // ignore
      }
      session.dc = undefined;
    }
    if (session.pc) {
      try {
        session.pc.close();
      } catch {
        // ignore
      }
      session.pc = undefined;
    }
  }

  private releasePeerResources(session: SenderPeerSession): void {
    this.closeExtraSenderLanes(session);
    this.closePeerRtc(session);
    releaseWakeLock(session.wakeLock);
    session.wakeLock = null;
  }

  private teardownSession(session: SenderPeerSession): void {
    session.cancelled = true;
    this.releasePeerResources(session);
    if (session.wssAckWaiter) {
      session.wssAckWaiter();
      session.wssAckWaiter = null;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;

    if (this.visibilityHandler && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.visibilityHandler);
    }
    if (this.onlineHandler && typeof window !== 'undefined') {
      window.removeEventListener('online', this.onlineHandler);
    }

    if (this.localWsReconnectTimer) clearTimeout(this.localWsReconnectTimer);
    if (this.localWsPingTimer) clearInterval(this.localWsPingTimer);

    if (this.localWs) {
      try {
        if (this.localWsConnected && this.localWs.readyState === WebSocket.OPEN) {
          this.localWs.send(JSON.stringify({ type: 'croc-unregister', roomId: this.roomId }));
        }
        this.localWs.close();
      } catch {
        // ignore
      }
      this.localWs = null;
    }

    for (const session of this.sessions.values()) {
      this.teardownSession(session);
    }
    this.sessions.clear();

    for (const c of this.mqttClients) {
      c.close();
    }
    this.mqttClients = [];
  }
}

export interface CrocReceiverStatus {
  status: PeerTransferStatus;
  message: string;
  fileInfo?: FileMetadata;
  senderDeviceName?: string;
  bytesTransferred: number;
  totalBytes: number;
  speedBps: number;
  transportMode: TransportMode;
}

export interface CrocReceiverCallbacks {
  onStatus?: (state: CrocReceiverStatus) => void;
  onCompleted?: (result: ReceivedFileResult) => void;
  onError?: (message: string) => void;
}

export class CrocReceiver {
  private payload: CrocQRPayload;
  private callbacks: CrocReceiverCallbacks;
  private deviceName = detectDeviceLabel();
  private fallbackSecret: string;
  private roomId = '';
  private topicRoot = '';
  private peerId = makePeerId('rx');
  private started = false;
  private closed = false;
  private completed = false;

  private channelType: 'local-ws' | 'mqtt' | null = null;
  private localWs: WebSocket | null = null;
  private mqttClients: MqttWsClient[] = [];
  private lockedMqttClient: MqttWsClient | null = null;
  private backupLockTimer: TimerHandle | null = null;
  private helloTimer: IntervalHandle | null = null;
  private wssLaneClients: Map<number, MqttWsClient> = new Map();

  private pake: PakeSession | null = null;
  private aesKey: CryptoKey | null = null;
  private pakeConfirmed = false;
  private senderDeviceName = 'Thiết bị gửi';
  private fileInfo?: FileMetadata;
  private transportMode: TransportMode = 'croc-p2p';

  private pc: RTCPeerConnection | null = null;
  private dc: RTCDataChannel | null = null;
  private pendingIceCandidates: RTCIceCandidateInit[] = [];
  private localCandidates: CandidateSummary = { hostIps: [], srflxIps: [] };
  private remoteCandidates: CandidateSummary = { hostIps: [], srflxIps: [] };
  private rtcFallbackTimer: TimerHandle | null = null;
  private transferStarted = false;

  private compressed = false;
  private expectedBytes = 0;
  private expectedChunks = 0;
  private originalSize = 0;
  private receivedChunks = new Map<number, ArrayBuffer>();
  private receivedWireBytes = 0;
  private pendingDecrypts = 0;
  private transferEndReceived = false;
  private endCheckTimer: TimerHandle | null = null;
  private ackTimer: IntervalHandle | null = null;
  private speed = new SpeedTracker();
  private wakeLock: WakeLockSentinelLike | null = null;
  private visibilityHandler: (() => void) | null = null;
  private onlineHandler: (() => void) | null = null;

  constructor(payload: CrocQRPayload, callbacks: CrocReceiverCallbacks) {
    this.payload = payload;
    this.callbacks = callbacks;
    this.fallbackSecret = `${payload.sessionId}:${payload.token}`;
    this.topicRoot = getSyncRoomKey(payload);
  }

  start(): void {
    if (this.started || this.closed) return;
    this.started = true;
    void this.initAndConnect();
  }

  private emitStatus(status: PeerTransferStatus, message: string): void {
    const total = this.originalSize || this.fileInfo?.size || 0;
    const displayBytes =
      this.expectedBytes > 0 && total > 0
        ? Math.min(total, Math.round((this.receivedWireBytes / this.expectedBytes) * total))
        : this.receivedWireBytes;
    this.callbacks.onStatus?.({
      status,
      message,
      fileInfo: this.fileInfo,
      senderDeviceName: this.senderDeviceName,
      bytesTransferred: status === 'completed' ? total : displayBytes,
      totalBytes: total,
      speedBps: this.speed.bps,
      transportMode: this.transportMode,
    });
  }

  private fail(message: string): void {
    if (this.closed || this.completed) return;
    this.emitStatus('error', message);
    this.callbacks.onError?.(message);
    this.close();
  }

  private async initAndConnect(): Promise<void> {
    this.roomId = await deriveCrocRoomId(this.payload);
    this.topicRoot = `croc/v10/${this.roomId}`;
    if (this.closed) return;

    this.bindLifecycleHandlers();
    this.emitStatus('handshaking', 'Đang tìm thiết bị gửi qua giao thức Croc...');

    // Race local /ws relay (if hosted on same origin) alongside MQTT WSS discovery
    this.connectMqttBrokers();
    void this.tryConnectLocalWs();
  }

  private bindLifecycleHandlers(): void {
    if (typeof document !== 'undefined') {
      this.visibilityHandler = () => {
        if (document.visibilityState === 'visible') this.ensureAlive();
      };
      document.addEventListener('visibilitychange', this.visibilityHandler);
    }
    if (typeof window !== 'undefined') {
      this.onlineHandler = () => this.ensureAlive();
      window.addEventListener('online', this.onlineHandler);
    }
  }

  private ensureAlive(): void {
    if (this.closed || this.completed) return;
    if (this.lockedMqttClient) {
      this.lockedMqttClient.ensureAlive();
    } else {
      for (const c of this.mqttClients) c.ensureAlive();
    }
  }

  private async tryConnectLocalWs(): Promise<void> {
    const wsUrl = getLocalWsUrl();
    if (!wsUrl) return;
    const available = await probeLocalRelayAvailable();
    if (!available || this.closed || this.pakeConfirmed) return;

    try {
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      this.localWs = ws;

      ws.onopen = () => {
        if (this.closed || this.pakeConfirmed) {
          ws.close();
          return;
        }
        ws.send(
          JSON.stringify({
            type: 'croc-join',
            roomId: this.roomId,
            deviceName: this.deviceName,
          })
        );
      };

      ws.onmessage = (ev) => {
        if (this.closed || this.completed) return;
        if (ev.data instanceof ArrayBuffer) {
          void this.handleBinaryFrame(new Uint8Array(ev.data));
          return;
        }
        if (typeof ev.data !== 'string') return;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(ev.data) as Record<string, unknown>;
        } catch {
          return;
        }
        void this.handleLocalWsMessage(msg);
      };

      ws.onclose = () => {
        if (this.channelType === 'local-ws' && !this.completed && !this.closed) {
          this.fail('Mất kết nối tới máy chủ chuyển tiếp Croc.');
        }
      };
    } catch {
      // WSS discovery continues unaffected
    }
  }

  private connectMqttBrokers(): void {
    const toPeerTopic = `${this.topicRoot}/to-peer/${this.peerId}`;
    const binLane0Topic = `${this.topicRoot}/bin/${this.peerId}/0`;

    for (const brokerUrl of PUBLIC_MQTT_BROKERS) {
      const client = new MqttWsClient('croc_r', [brokerUrl]);
      client.onConnected = () => {
        if (this.closed || this.channelType === 'local-ws') return;
        client.subscribe(toPeerTopic);
        client.subscribe(binLane0Topic);
        this.publishHello(client);
      };
      client.onMessage = (topic, bytes) => {
        if (this.closed || this.completed || this.channelType === 'local-ws') return;
        if (topic.includes('/bin/')) {
          void this.handleBinaryFrame(bytes);
          return;
        }
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
        } catch {
          return;
        }
        void this.handleMqttMessage(client, msg);
      };
      client.connect();
      this.mqttClients.push(client);
    }

    // Re-send hello periodically until sender responds (supports QR scanned before sender is ready)
    this.helloTimer = setInterval(() => {
      if (this.closed || this.pakeConfirmed || this.channelType === 'local-ws') {
        if (this.helloTimer) {
          clearInterval(this.helloTimer);
          this.helloTimer = null;
        }
        return;
      }
      for (const c of this.mqttClients) {
        if (c.isConnected) this.publishHello(c);
      }
    }, 2200);
  }

  private publishHello(client: MqttWsClient): void {
    if (this.closed || this.pakeConfirmed || this.lockedMqttClient) return;
    client.publishJson(`${this.topicRoot}/to-sender`, {
      type: 'croc-hello',
      peerId: this.peerId,
      deviceName: this.deviceName,
    });
  }

  private sendRawCtrl(ctrl: Record<string, unknown>): void {
    if (this.channelType === 'local-ws') {
      if (this.localWs && this.localWs.readyState === WebSocket.OPEN) {
        this.localWs.send(
          JSON.stringify({
            type: 'croc-ctrl',
            roomId: this.roomId,
            ctrl,
          })
        );
      }
      return;
    }
    if (this.lockedMqttClient && this.lockedMqttClient.isConnected) {
      this.lockedMqttClient.publishJson(`${this.topicRoot}/to-sender`, {
        ...ctrl,
        peerId: this.peerId,
      });
    }
  }

  private async sendEncryptedCtrl(payload: Record<string, unknown>): Promise<void> {
    const enc = await encryptControlJson(payload, this.aesKey, this.fallbackSecret);
    this.sendRawCtrl({ type: 'enc', d: enc });
  }

  private async handleLocalWsMessage(msg: Record<string, unknown>): Promise<void> {
    const type = typeof msg.type === 'string' ? msg.type : '';
    if (type === 'croc-joined' && !this.lockedMqttClient) {
      this.channelType = 'local-ws';
      this.senderDeviceName = String(msg.senderDeviceName || 'Thiết bị gửi');
      this.closeAllMqttClients();
      if (this.helloTimer) {
        clearInterval(this.helloTimer);
        this.helloTimer = null;
      }
      this.emitStatus('handshaking', 'Đã tìm thấy thiết bị gửi, đang bắt tay PAKE...');
      return;
    }
    if (type === 'croc-ctrl') {
      const ctrl = msg.ctrl as Record<string, unknown> | undefined;
      if (ctrl) await this.handlePeerCtrl(ctrl);
      return;
    }
    if (type === 'croc-session-closed') {
      if (!this.completed) {
        this.fail(String(msg.reason || 'Thiết bị gửi đã đóng kết nối.'));
      }
      return;
    }
    if (type === 'error' && !this.channelType) {
      // Room might be on MQTT WSS instead — quietly close local WS and keep waiting on WSS
      try {
        this.localWs?.close();
      } catch {
        // ignore
      }
      this.localWs = null;
    }
  }

  private async handleMqttMessage(
    client: MqttWsClient,
    msg: Record<string, unknown>
  ): Promise<void> {
    const type = typeof msg.type === 'string' ? msg.type : '';

    if (type === 'pake-init' && !this.lockedMqttClient) {
      if (client.currentBrokerUrl === TURBO_MQTT_BROKER) {
        if (this.backupLockTimer) {
          clearTimeout(this.backupLockTimer);
          this.backupLockTimer = null;
        }
        await this.lockMqttClientAndReply(client, msg);
      } else if (!this.backupLockTimer) {
        // Grace period so HiveMQ (4-lane turbo broker) wins over throttled backup brokers
        this.backupLockTimer = setTimeout(() => {
          this.backupLockTimer = null;
          if (!this.lockedMqttClient && !this.closed && this.channelType !== 'local-ws') {
            void this.lockMqttClientAndReply(client, msg);
          }
        }, 850);
      }
      return;
    }

    if (this.lockedMqttClient && client !== this.lockedMqttClient) return;
    await this.handlePeerCtrl(msg);
  }

  private async lockMqttClientAndReply(
    winner: MqttWsClient,
    initMsg: Record<string, unknown>
  ): Promise<void> {
    if (this.lockedMqttClient || this.closed) return;
    this.channelType = 'mqtt';
    this.lockedMqttClient = winner;

    if (this.helloTimer) {
      clearInterval(this.helloTimer);
      this.helloTimer = null;
    }
    // Close losing brokers immediately so zero extra sockets stay open
    for (const c of this.mqttClients) {
      if (c !== winner) c.close();
    }
    this.mqttClients = [winner];

    if (this.localWs) {
      try {
        this.localWs.close();
      } catch {
        // ignore
      }
      this.localWs = null;
    }

    await this.handlePeerCtrl(initMsg);
  }

  private async handlePeerCtrl(msg: Record<string, unknown>): Promise<void> {
    if (this.closed || this.completed) return;
    const type = typeof msg.type === 'string' ? msg.type : '';

    if (type === 'pake-init' && !this.pake) {
      if (typeof msg.senderDeviceName === 'string') {
        this.senderDeviceName = msg.senderDeviceName;
      }
      const peerPake = msg.pake as PakeMessage | null | undefined;
      if (peerPake) {
        const pake = await startCrocPake(this.payload, this.roomId, 'receiver');
        this.pake = pake;
        if (pake) {
          const derived = await finishCrocPake(pake, peerPake, 'sender', this.roomId);
          if (!derived) {
            this.fail('Xác thực mã khóa Croc thất bại (mã QR không khớp).');
            return;
          }
          this.aesKey = derived.aesKey;
          this.sendRawCtrl({
            type: 'pake-reply',
            pake: { pub: pake.publicKeyB64, mac: pake.macB64 } satisfies PakeMessage,
          });
        } else {
          this.sendRawCtrl({ type: 'pake-reply', pake: null });
        }
      } else {
        this.sendRawCtrl({ type: 'pake-reply', pake: null });
      }
      return;
    }

    if (type === 'pake-confirm') {
      this.pakeConfirmed = true;
      this.emitStatus('handshaking', 'Khóa AES-256-GCM sẵn sàng, đang thương lượng kênh...');
      if (typeof RTCPeerConnection === 'undefined') {
        void this.fallbackToRelay();
      } else {
        this.armRtcFallbackTimer(RTC_TIMEOUT_MS);
      }
      return;
    }

    if (type === 'pake-error') {
      this.fail(String(msg.message || 'Xác thực mã khóa Croc thất bại.'));
      return;
    }

    if (type === 'enc' && typeof msg.d === 'string') {
      const inner = await decryptControlJson(msg.d, this.aesKey, this.fallbackSecret);
      if (!inner) return;
      await this.handleEncryptedCtrl(inner);
    }
  }

  private armRtcFallbackTimer(delayMs: number): void {
    if (this.rtcFallbackTimer) clearTimeout(this.rtcFallbackTimer);
    this.rtcFallbackTimer = setTimeout(() => {
      if (this.closed || this.completed || this.transferStarted) return;
      if (
        this.pc &&
        (this.pc.iceConnectionState === 'checking' || this.pc.iceConnectionState === 'connected') &&
        delayMs === RTC_TIMEOUT_MS
      ) {
        this.armRtcFallbackTimer(RTC_GRACE_MS);
        return;
      }
      void this.fallbackToRelay();
    }, delayMs);
  }

  private async handleEncryptedCtrl(msg: Record<string, unknown>): Promise<void> {
    const type = typeof msg.type === 'string' ? msg.type : '';

    if (type === 'file-meta' && msg.fileInfo) {
      this.fileInfo = msg.fileInfo as FileMetadata;
      this.originalSize = this.fileInfo.size;
      if (typeof msg.senderDeviceName === 'string') {
        this.senderDeviceName = msg.senderDeviceName;
      }
      this.emitStatus('handshaking', `Sẵn sàng nhận ${this.fileInfo.name}...`);
      return;
    }

    if (type === 'rtc-offer' && msg.sdp && !this.transferStarted) {
      if (typeof RTCPeerConnection === 'undefined') {
        void this.fallbackToRelay();
        return;
      }
      try {
        const pc = new RTCPeerConnection(CROC_RTC_CONFIG);
        this.pc = pc;

        pc.onicecandidate = (ev) => {
          if (ev.candidate && !this.closed && !this.transferStarted) {
            recordIceCandidate(this.localCandidates, ev.candidate.candidate);
            void this.sendEncryptedCtrl({
              type: 'rtc-ice',
              candidate: ev.candidate.toJSON(),
            });
          }
        };

        pc.oniceconnectionstatechange = () => {
          if (pc.iceConnectionState === 'failed' && !this.transferStarted) {
            void this.fallbackToRelay();
          }
        };

        pc.ondatachannel = (ev) => {
          const dc = ev.channel;
          dc.binaryType = 'arraybuffer';
          this.dc = dc;

          dc.onopen = async () => {
            if (this.closed || this.transferStarted) return;
            if (this.rtcFallbackTimer) {
              clearTimeout(this.rtcFallbackTimer);
              this.rtcFallbackTimer = null;
            }
            const det = await detectLanNetworkInfo(
              pc,
              this.localCandidates,
              this.remoteCandidates
            );
            this.transportMode = det.mode;
            this.transferStarted = true;

            if (det.mode === 'localsend-lan') {
              this.emitStatus(
                'p2p-ready',
                'Cùng mạng gia đình — đã nối LocalSend LAN tốc độ tối đa!'
              );
              const preparePayload = {
                type: 'localsend-prepare-upload',
                protocol: LOCAL_SEND_PROTOCOL,
                fileToken: makeLocalSendToken(),
              };
              if (!sendDcCtrl(dc, preparePayload)) {
                await this.sendEncryptedCtrl(preparePayload);
              }
            } else {
              this.emitStatus(
                'p2p-ready',
                det.mode === 'croc-turn'
                  ? 'Đã nối Croc TURN P2P, đang bắt đầu...'
                  : 'Đã nối Croc P2P trực tiếp, đang bắt đầu...'
              );
              if (!sendDcCtrl(dc, { type: 'start-rtc' })) {
                await this.sendEncryptedCtrl({ type: 'start-rtc' });
              }
            }
          };

          dc.onmessage = (msgEv) => {
            if (typeof msgEv.data === 'string') {
              try {
                const parsed = JSON.parse(msgEv.data) as Record<string, unknown>;
                if (parsed.__lsCtrl === true) {
                  void this.handleEncryptedCtrl(parsed);
                }
              } catch {
                // ignore
              }
              return;
            }
            if (msgEv.data instanceof ArrayBuffer) {
              void this.handleBinaryFrame(
                new Uint8Array(msgEv.data),
                this.transportMode === 'localsend-lan'
              );
            }
          };
        };

        await pc.setRemoteDescription(new RTCSessionDescription(msg.sdp as RTCSessionDescriptionInit));
        for (const cand of this.pendingIceCandidates.splice(0)) {
          await pc.addIceCandidate(new RTCIceCandidate(cand)).catch(() => {});
        }
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        await this.sendEncryptedCtrl({ type: 'rtc-answer', sdp: answer });
      } catch {
        void this.fallbackToRelay();
      }
      return;
    }

    if (type === 'rtc-ice' && msg.candidate && this.pc) {
      const cand = msg.candidate as RTCIceCandidateInit;
      recordIceCandidate(this.remoteCandidates, cand.candidate);
      if (this.pc.remoteDescription) {
        await this.pc.addIceCandidate(new RTCIceCandidate(cand)).catch(() => {});
      } else {
        this.pendingIceCandidates.push(cand);
      }
      return;
    }

    if (type === 'transfer-begin') {
      if (this.rtcFallbackTimer) {
        clearTimeout(this.rtcFallbackTimer);
        this.rtcFallbackTimer = null;
      }
      this.transferStarted = true;
      this.compressed = Boolean(msg.compressed);
      this.expectedBytes = typeof msg.totalBytes === 'number' ? msg.totalBytes : 0;
      this.expectedChunks = typeof msg.totalChunks === 'number' ? msg.totalChunks : 0;
      this.originalSize =
        typeof msg.originalSize === 'number' ? msg.originalSize : this.fileInfo?.size || this.expectedBytes;
      if (typeof msg.transportMode === 'string') {
        this.transportMode = msg.transportMode as TransportMode;
      }
      this.wakeLock = await requestWakeLock();
      this.emitStatus(
        'transferring',
        this.transportMode === 'localsend-lan'
          ? 'Đang nhận tốc độ tối đa qua LocalSend LAN...'
          : 'Đang nhận dữ liệu bảo mật Croc...'
      );

      if (this.transportMode === 'croc-wss-relay') {
        this.startPeriodicWssAck();
      }
      if (this.expectedChunks === 0) {
        await this.finalizeFile();
      }
      return;
    }

    if (type === 'fallback-relay') {
      if (this.completed || this.closed) return;
      this.receivedChunks.clear();
      this.receivedWireBytes = 0;
      this.transferEndReceived = false;
      this.transferStarted = false;
      this.expectedBytes = 0;
      this.expectedChunks = 0;
      if (this.endCheckTimer) {
        clearTimeout(this.endCheckTimer);
        this.endCheckTimer = null;
      }
      this.emitStatus(
        'handshaking',
        'Kênh LAN bị gián đoạn, đang tự động chuyển sang Croc bảo mật...'
      );
      void this.fallbackToRelay();
      return;
    }

    if (type === 'transfer-end') {
      this.transferEndReceived = true;
      if (typeof msg.totalChunks === 'number') {
        this.expectedChunks = msg.totalChunks;
      }
      this.scheduleCompletionCheck();
    }
  }

  private async openReceiverWssLanes(): Promise<number[]> {
    const active: number[] = [0];
    if (!this.lockedMqttClient || this.lockedMqttClient.currentBrokerUrl !== TURBO_MQTT_BROKER) {
      return active;
    }

    const extraIds = Array.from({ length: WSS_TURBO_LANES - 1 }, (_, i) => i + 1);
    await Promise.all(
      extraIds.map(
        (laneId) =>
          new Promise<void>((resolve) => {
            const c = new MqttWsClient(`croc_rl${laneId}`, [TURBO_MQTT_BROKER]);
            let settled = false;
            const done = () => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              resolve();
            };
            const timer = setTimeout(() => {
              c.close();
              done();
            }, 2600);

            c.onConnected = () => {
              if (this.closed || this.completed) {
                c.close();
                done();
                return;
              }
              c.setPingPaused(true);
              c.subscribe(`${this.topicRoot}/bin/${this.peerId}/${laneId}`);
              this.wssLaneClients.set(laneId, c);
              active.push(laneId);
              done();
            };
            c.onMessage = (_topic, bytes) => {
              if (!this.closed && !this.completed) {
                void this.handleBinaryFrame(bytes);
              }
            };
            c.onFatalError = () => done();
            c.connect();
          })
      )
    );

    this.lockedMqttClient.setPingPaused(true);
    return active.sort((a, b) => a - b);
  }

  private async fallbackToRelay(): Promise<void> {
    if (this.closed || this.completed || this.transferStarted) return;
    if (this.rtcFallbackTimer) {
      clearTimeout(this.rtcFallbackTimer);
      this.rtcFallbackTimer = null;
    }
    this.closeRtc();

    if (this.channelType === 'local-ws') {
      this.transferStarted = true;
      this.transportMode = 'croc-ws-relay';
      this.emitStatus('handshaking', 'Chuyển sang đường hầm Croc tốc độ cao...');
      await this.sendEncryptedCtrl({ type: 'start-ws-relay' });
      return;
    }

    this.transferStarted = true;
    this.transportMode = 'croc-wss-relay';
    this.emitStatus('handshaking', 'Đang mở luồng nhận Croc WSS mã hóa...');
    const lanes = await this.openReceiverWssLanes();
    await this.sendEncryptedCtrl({ type: 'start-wss-relay', lanes });
  }

  private startPeriodicWssAck(): void {
    if (this.ackTimer) clearInterval(this.ackTimer);
    this.ackTimer = setInterval(() => {
      if (this.closed || this.completed) return;
      void this.sendEncryptedCtrl({
        type: 'wss-ack',
        acked: this.receivedChunks.size,
      });
    }, 350);
  }

  private async handleBinaryFrame(bytes: Uint8Array, allowRawDtls = false): Promise<void> {
    if (this.closed || this.completed) return;
    const copy = cloneUint8(bytes);
    this.pendingDecrypts += 1;
    try {
      const decoded = await unpackCrocChunkFrame(
        copy,
        this.aesKey,
        this.fallbackSecret,
        allowRawDtls
      );
      if (!decoded || this.receivedChunks.has(decoded.seq)) return;

      this.receivedChunks.set(decoded.seq, decoded.data);
      this.receivedWireBytes += decoded.data.byteLength;
      this.speed.update(this.receivedWireBytes);

      const step = this.transportMode === 'localsend-lan' ? 8 : 3;
      if (decoded.seq % step === 0 || this.receivedChunks.size === this.expectedChunks) {
        this.emitStatus(
          'transferring',
          this.transportMode === 'localsend-lan'
            ? 'Đang nhận tốc độ tối đa qua LocalSend LAN...'
            : 'Đang nhận dữ liệu bảo mật Croc...'
        );
      }

      const hasAllChunks =
        this.expectedChunks > 0 && this.receivedChunks.size >= this.expectedChunks;
      const hasAllBytes =
        this.expectedBytes === 0 || this.receivedWireBytes >= this.expectedBytes;

      if (hasAllChunks && hasAllBytes) {
        await this.finalizeFile();
      } else if (this.transferEndReceived) {
        this.scheduleCompletionCheck();
      }
    } catch {
      // ignore corrupted/duplicate frame; selective-repeat will recover
    } finally {
      this.pendingDecrypts -= 1;
    }
  }

  private scheduleCompletionCheck(): void {
    if (this.endCheckTimer) clearTimeout(this.endCheckTimer);
    this.endCheckTimer = setTimeout(() => {
      if (this.closed || this.completed) return;
      if (this.pendingDecrypts > 0) {
        this.scheduleCompletionCheck();
        return;
      }
      const hasAllChunks =
        this.expectedChunks > 0 && this.receivedChunks.size >= this.expectedChunks;
      const hasAllBytes =
        this.expectedBytes === 0 || this.receivedWireBytes >= this.expectedBytes;
      if (hasAllChunks && hasAllBytes) {
        void this.finalizeFile();
        return;
      }
      const missing: number[] = [];
      for (let i = 0; i < this.expectedChunks && missing.length < 64; i++) {
        if (!this.receivedChunks.has(i)) missing.push(i);
      }
      void this.sendEncryptedCtrl({
        type: 'wss-ack',
        acked: this.receivedChunks.size,
        missing,
      });
    }, 180);
  }

  private async finalizeFile(): Promise<void> {
    if (this.completed || this.closed) return;
    this.completed = true;

    if (this.ackTimer) {
      clearInterval(this.ackTimer);
      this.ackTimer = null;
    }
    if (this.endCheckTimer) {
      clearTimeout(this.endCheckTimer);
      this.endCheckTimer = null;
    }

    const sortedSeqs = Array.from(this.receivedChunks.keys()).sort((a, b) => a - b);
    const ordered: ArrayBuffer[] = [];
    for (const seq of sortedSeqs) {
      const part = this.receivedChunks.get(seq);
      if (part) ordered.push(part);
    }
    this.receivedChunks.clear();

    const mimeType = this.fileInfo?.mimeType || 'application/octet-stream';
    const fileName = this.fileInfo?.name || 'croc_received_file';
    const blob = await restoreCrocBlob(ordered, this.compressed, mimeType);

    let verifiedSha256: boolean | undefined;
    if (this.fileInfo?.sha256) {
      const actualSha = await computeBlobSha256(blob);
      if (actualSha) {
        verifiedSha256 = actualSha === this.fileInfo.sha256;
        if (!verifiedSha256) {
          this.completed = false;
          this.fail('Kiểm tra toàn vẹn SHA-256 thất bại. Vui lòng thử lại.');
          return;
        }
      }
    }

    // Send 'done' over BOTH DataChannel (instant) and encrypted signaling (guaranteed)
    sendDcCtrl(this.dc, { type: 'done' });
    await this.sendEncryptedCtrl({ type: 'done' });
    this.lockedMqttClient?.setPingPaused(false);
    this.closeExtraReceiverLanes();
    releaseWakeLock(this.wakeLock);
    this.wakeLock = null;

    // Delay DataChannel close slightly so SCTP flushes the 'done' ack cleanly to sender
    const oldDc = this.dc;
    const oldPc = this.pc;
    this.dc = null;
    this.pc = null;
    setTimeout(() => {
      try {
        oldDc?.close();
      } catch {
        // ignore
      }
      try {
        oldPc?.close();
      } catch {
        // ignore
      }
    }, 450);

    const downloadUrl =
      typeof document !== 'undefined' ? triggerFileDownload(blob, fileName) : '';

    this.emitStatus('completed', 'Đã Nhận File');
    this.callbacks.onCompleted?.({
      name: fileName,
      size: blob.size,
      mimeType,
      blob,
      downloadUrl,
      senderDeviceName: this.senderDeviceName,
      transportMode: this.transportMode,
      verifiedSha256,
    });
  }

  private closeExtraReceiverLanes(): void {
    for (const c of this.wssLaneClients.values()) {
      c.close();
    }
    this.wssLaneClients.clear();
  }

  private closeAllMqttClients(): void {
    this.closeExtraReceiverLanes();
    for (const c of this.mqttClients) {
      c.close();
    }
    this.mqttClients = [];
    this.lockedMqttClient = null;
  }

  private closeRtc(): void {
    if (this.dc) {
      try {
        this.dc.close();
      } catch {
        // ignore
      }
      this.dc = null;
    }
    if (this.pc) {
      try {
        this.pc.close();
      } catch {
        // ignore
      }
      this.pc = null;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;

    if (this.visibilityHandler && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.visibilityHandler);
    }
    if (this.onlineHandler && typeof window !== 'undefined') {
      window.removeEventListener('online', this.onlineHandler);
    }

    if (this.helloTimer) clearInterval(this.helloTimer);
    if (this.backupLockTimer) clearTimeout(this.backupLockTimer);
    if (this.rtcFallbackTimer) clearTimeout(this.rtcFallbackTimer);
    if (this.ackTimer) clearInterval(this.ackTimer);
    if (this.endCheckTimer) clearTimeout(this.endCheckTimer);

    if (!this.completed) {
      try {
        this.sendRawCtrl({ type: 'cancel' });
      } catch {
        // ignore
      }
    }

    this.closeRtc();
    this.closeAllMqttClients();
    if (this.localWs) {
      try {
        this.localWs.close();
      } catch {
        // ignore
      }
      this.localWs = null;
    }
    releaseWakeLock(this.wakeLock);
    this.wakeLock = null;
  }
}
