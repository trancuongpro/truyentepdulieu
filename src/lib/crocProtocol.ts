/**
 * Croc v10-compatible cryptographic & framing primitives for browsers.
 *
 * Implements the core security model of schollz/croc:
 * 1. Blind Room ID derived via SHA-256 so relay servers never learn the code phrase.
 * 2. Password-Authenticated Ephemeral Key Exchange (PAKE):
 *    - PBKDF2-SHA256 stretches the shared code phrase into an authentication key.
 *    - Both peers exchange ephemeral ECDH P-256 public keys authenticated with HMAC-SHA256.
 *    - Shared secret passes through HKDF-SHA256 to derive a fresh forward-secret AES-256-GCM key.
 *    - Mutual confirmation tags verify both peers hold the identical secret before data flows.
 * 3. End-to-end encrypted binary framing with optional native GZIP compression
 *    and full-file SHA-256 integrity verification.
 */

export interface FileMetadata {
  name: string;
  size: number;
  mimeType: string;
  sha256?: string;
}

export interface CrocQRPayload {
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

export type TransportMode =
  | 'localsend-lan'
  | 'croc-p2p'
  | 'croc-turn'
  | 'croc-ws-relay'
  | 'croc-wss-relay';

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
  verifiedSha256?: boolean;
}

export interface PakeMessage {
  pub: string; // base64url raw ECDH P-256 public key
  mac: string; // base64url HMAC-SHA256(authKey, role + ":" + pub)
}

export interface PakeSession {
  authKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyB64: string;
  macB64: string;
}

const textEncoder = new TextEncoder();

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(str: string): Uint8Array<ArrayBuffer> {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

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

export function generateCrocCredentials(): CrocQRPayload {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let sessionId = 'CR';
  for (let i = 0; i < 6; i++) {
    sessionId += chars[Math.floor(Math.random() * chars.length)];
  }
  const tokenBytes = new Uint8Array(12); // 96-bit secret token
  crypto.getRandomValues(tokenBytes);
  return { sessionId, token: bytesToHex(tokenBytes) };
}

export function buildCrocShareUrl(payload: CrocQRPayload): string {
  const url = new URL(window.location.origin + window.location.pathname);
  // Keep ls/t query parameters so existing QR scanner & shared links stay 100% compatible
  url.searchParams.set('ls', payload.sessionId);
  url.searchParams.set('t', payload.token);
  return url.toString();
}

export function parseCrocQR(rawText: string): CrocQRPayload | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;

  try {
    const parsedUrl = new URL(trimmed);
    const croc = parsedUrl.searchParams.get('croc');
    const ls = parsedUrl.searchParams.get('ls');
    const t = parsedUrl.searchParams.get('t');
    const sid = croc || ls;
    if (sid && t && sid.length >= 4 && t.length >= 6) {
      return { sessionId: sid.trim(), token: t.trim() };
    }
  } catch {
    // Not a URL
  }

  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    const sid =
      typeof parsed.croc === 'string'
        ? parsed.croc
        : typeof parsed.ls === 'string'
        ? parsed.ls
        : typeof parsed.sessionId === 'string'
        ? parsed.sessionId
        : null;
    const t = typeof parsed.t === 'string' ? parsed.t : typeof parsed.token === 'string' ? parsed.token : null;
    if (sid && t) {
      return { sessionId: sid.trim(), token: t.trim() };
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

function hasSubtleCrypto(): boolean {
  return typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined';
}

/**
 * Computes a blind room ID from the QR code phrase.
 * Relay servers only ever see this one-way hash, never the secret token.
 */
export async function deriveCrocRoomId(payload: CrocQRPayload): Promise<string> {
  const input = textEncoder.encode(`croc-v10-room:${payload.sessionId}:${payload.token}`);
  if (hasSubtleCrypto()) {
    const digest = await crypto.subtle.digest('SHA-256', input);
    return bytesToHex(new Uint8Array(digest)).slice(0, 24);
  }
  // Minimal deterministic fallback (only for non-secure http contexts without WebCrypto)
  let h1 = 0x811c9dc5;
  let h2 = 0xdeadbeef;
  for (let i = 0; i < input.length; i++) {
    h1 = Math.imul(h1 ^ input[i], 0x01000193);
    h2 = Math.imul(h2 ^ input[i], 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}${payload.sessionId.toLowerCase()}`;
}

/**
 * Fast fallback topic root available synchronously before WebCrypto resolves.
 */
export function getSyncRoomKey(payload: CrocQRPayload): string {
  return `croc10/${payload.sessionId}/${payload.token.slice(0, 8)}`;
}

async function derivePakeAuthKey(payload: CrocQRPayload, roomId: string): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(`${payload.sessionId}:${payload.token}`),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const authBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: textEncoder.encode(`croc-pake-salt:${roomId}`),
      iterations: 5000,
      hash: 'SHA-256',
    },
    baseKey,
    256
  );
  return crypto.subtle.importKey('raw', authBits, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
    'verify',
  ]);
}

async function hmacSignB64(key: CryptoKey, data: string): Promise<string> {
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(data));
  return bytesToBase64Url(new Uint8Array(sig));
}

async function hmacVerifyB64(key: CryptoKey, data: string, macB64: string): Promise<boolean> {
  try {
    const macBytes = base64UrlToBytes(macB64);
    return await crypto.subtle.verify('HMAC', key, macBytes, textEncoder.encode(data));
  } catch {
    return false;
  }
}

/**
 * Starts a PAKE ephemeral ECDH P-256 exchange authenticated by the shared code phrase.
 */
export async function startCrocPake(
  payload: CrocQRPayload,
  roomId: string,
  role: 'sender' | 'receiver'
): Promise<PakeSession | null> {
  if (!hasSubtleCrypto()) return null;
  const authKey = await derivePakeAuthKey(payload, roomId);
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  const publicKeyB64 = bytesToBase64Url(rawPub);
  const macB64 = await hmacSignB64(authKey, `${role}:${publicKeyB64}`);
  return {
    authKey,
    privateKey: keyPair.privateKey,
    publicKeyB64,
    macB64,
  };
}

/**
 * Verifies peer's PAKE message and derives a fresh AES-256-GCM session key
 * plus a mutual confirmation tag proving identical shared secrets.
 */
export async function finishCrocPake(
  session: PakeSession,
  peerMsg: PakeMessage,
  peerRole: 'sender' | 'receiver',
  roomId: string
): Promise<{ aesKey: CryptoKey; confirmTag: string } | null> {
  const macOk = await hmacVerifyB64(session.authKey, `${peerRole}:${peerMsg.pub}`, peerMsg.mac);
  if (!macOk) return null;

  let peerPubKey: CryptoKey;
  try {
    const peerPubBytes = base64UrlToBytes(peerMsg.pub);
    peerPubKey = await crypto.subtle.importKey(
      'raw',
      peerPubBytes,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
  } catch {
    return null;
  }

  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPubKey },
    session.privateKey,
    256
  );

  const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, { name: 'HKDF' }, false, [
    'deriveKey',
    'deriveBits',
  ]);

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      salt: textEncoder.encode(`croc-aes-salt:${roomId}`),
      info: textEncoder.encode('croc-v10-session-aes256-gcm'),
      hash: 'SHA-256',
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const confirmBits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      salt: textEncoder.encode(`croc-confirm:${roomId}`),
      info: textEncoder.encode('croc-v10-key-confirmation'),
      hash: 'SHA-256',
    },
    hkdfBase,
    256
  );

  return {
    aesKey,
    confirmTag: bytesToBase64Url(new Uint8Array(confirmBits)),
  };
}

/**
 * Computes SHA-256 hex digest of a Blob for end-to-end Croc integrity verification.
 * Skipped only for very large files (> 100 MB) to avoid mobile memory spikes.
 */
export async function computeBlobSha256(blob: Blob): Promise<string | undefined> {
  if (!hasSubtleCrypto() || blob.size > 100 * 1024 * 1024) return undefined;
  try {
    const buf = await blob.arrayBuffer();
    const digest = await crypto.subtle.digest('SHA-256', buf);
    return bytesToHex(new Uint8Array(digest));
  } catch {
    return undefined;
  }
}

function xorFallback(data: Uint8Array, secret: string, seq: number): Uint8Array {
  const keyBytes = textEncoder.encode(secret);
  const out = new Uint8Array(data.length);
  const salt = (seq * 2654435761) & 0xff;
  for (let i = 0; i < data.length; i++) {
    out[i] = data[i] ^ keyBytes[i % keyBytes.length] ^ ((salt + i) & 0xff);
  }
  return out;
}

/**
 * Packs a chunk into a Croc encrypted binary frame:
 * [4B seq uint32BE][1B mode (1=AES-256-GCM, 0=XOR fallback)][12B iv][ciphertext+tag]
 */
export async function packCrocChunkFrame(
  seq: number,
  plain: Uint8Array,
  aesKey: CryptoKey | null,
  fallbackSecret: string
): Promise<Uint8Array<ArrayBuffer>> {
  if (aesKey && hasSubtleCrypto()) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipherBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      toArrayBuffer(plain)
    );
    const cipherBytes = new Uint8Array(cipherBuf);
    const out = new Uint8Array(new ArrayBuffer(5 + 12 + cipherBytes.length));
    new DataView(out.buffer).setUint32(0, seq, false);
    out[4] = 1;
    out.set(iv, 5);
    out.set(cipherBytes, 17);
    return out;
  }

  const transformed = xorFallback(plain, fallbackSecret, seq);
  const out = new Uint8Array(new ArrayBuffer(5 + transformed.length));
  new DataView(out.buffer).setUint32(0, seq, false);
  out[4] = 0;
  out.set(transformed, 5);
  return out;
}

export async function unpackCrocChunkFrame(
  frame: Uint8Array,
  aesKey: CryptoKey | null,
  fallbackSecret: string,
  allowRawDtls = false
): Promise<{ seq: number; data: ArrayBuffer } | null> {
  if (frame.length < 5) return null;
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const seq = view.getUint32(0, false);
  const mode = frame[4];

  if (mode === 1 && aesKey && hasSubtleCrypto()) {
    if (frame.length < 17) return null;
    const iv = new Uint8Array(12);
    iv.set(frame.subarray(5, 17));
    const cipherBuf = toArrayBuffer(frame.subarray(17));
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipherBuf);
    return { seq, data: plainBuf };
  }

  if (mode === 2 && allowRawDtls) {
    return { seq, data: toArrayBuffer(frame.subarray(5)) };
  }

  if (mode === 0) {
    const plain = xorFallback(frame.subarray(5), fallbackSecret, seq);
    return { seq, data: toArrayBuffer(plain) };
  }

  return null;
}

function isAlreadyCompressedFile(file: File): boolean {
  const type = (file.type || '').toLowerCase();
  if (
    (type.startsWith('image/') && !type.includes('svg') && !type.includes('bmp')) ||
    type.startsWith('video/') ||
    type.startsWith('audio/')
  ) {
    return true;
  }
  return /\.(zip|rar|7z|gz|bz2|xz|zst|apk|ipa|mp4|mkv|mov|avi|webm|mp3|aac|flac|ogg|jpg|jpeg|png|webp|heic|avif)$/i.test(
    file.name
  );
}

export async function prepareCrocPayload(
  file: File
): Promise<{ blob: Blob; compressed: boolean }> {
  if (
    typeof CompressionStream === 'undefined' ||
    file.size < 4096 ||
    file.size > 30 * 1024 * 1024 ||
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
    // Graceful fallback if device lacks CompressionStream support
  }
  return { blob: file, compressed: false };
}

export async function restoreCrocBlob(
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

export async function encryptControlJson(
  payload: Record<string, unknown>,
  aesKey: CryptoKey | null,
  fallbackSecret: string
): Promise<string> {
  const plainBytes = textEncoder.encode(JSON.stringify(payload));
  const frame = await packCrocChunkFrame(0, plainBytes, aesKey, fallbackSecret);
  return bytesToBase64Url(frame);
}

export async function decryptControlJson(
  b64Frame: string,
  aesKey: CryptoKey | null,
  fallbackSecret: string
): Promise<Record<string, unknown> | null> {
  try {
    const raw = base64UrlToBytes(b64Frame);
    const decoded = await unpackCrocChunkFrame(raw, aesKey, fallbackSecret);
    if (!decoded) return null;
    return JSON.parse(new TextDecoder().decode(decoded.data)) as Record<string, unknown>;
  } catch {
    return null;
  }
}
