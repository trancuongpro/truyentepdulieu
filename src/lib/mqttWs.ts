/**
 * Minimal, dependency-free MQTT 3.1.1 over WebSocket (WSS) client
 * Designed for static & full-stack browser builds (PC, Android, iOS Safari)
 * with parallel multi-broker support, 4G-tolerant timeouts, and auto-reconnect.
 */

export const TURBO_MQTT_BROKER = 'wss://broker.hivemq.com:8884/mqtt';

export const PUBLIC_MQTT_BROKERS = [
  TURBO_MQTT_BROKER,
  'wss://broker.emqx.io:8084/mqtt',
];

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function encodeRemainingLength(len: number): number[] {
  const bytes: number[] = [];
  let value = len;
  do {
    let digit = value % 128;
    value = Math.floor(value / 128);
    if (value > 0) digit |= 0x80;
    bytes.push(digit);
  } while (value > 0);
  return bytes;
}

function encodeUtf8String(str: string): Uint8Array<ArrayBuffer> {
  const bytes = encoder.encode(str);
  const out = new Uint8Array(new ArrayBuffer(2 + bytes.length));
  out[0] = (bytes.length >> 8) & 0xff;
  out[1] = bytes.length & 0xff;
  out.set(bytes, 2);
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function buildConnectPacket(clientId: string): Uint8Array<ArrayBuffer> {
  const varHeader = new Uint8Array([
    0x00, 0x04, 0x4d, 0x51, 0x54, 0x54, // Protocol Name "MQTT"
    0x04, // Protocol Level 4 (3.1.1)
    0x02, // Clean Session
    0x00, 0x3c, // Keep Alive = 60s
  ]);
  const payload = encodeUtf8String(clientId);
  const remLen = encodeRemainingLength(varHeader.length + payload.length);
  return concatBytes(new Uint8Array([0x10, ...remLen]), varHeader, payload);
}

function buildSubscribePacket(packetId: number, topic: string): Uint8Array<ArrayBuffer> {
  const varHeader = new Uint8Array([(packetId >> 8) & 0xff, packetId & 0xff]);
  const topicBytes = encodeUtf8String(topic);
  const qosByte = new Uint8Array([0x00]); // QoS 0 for lowest latency
  const remLen = encodeRemainingLength(varHeader.length + topicBytes.length + qosByte.length);
  return concatBytes(new Uint8Array([0x82, ...remLen]), varHeader, topicBytes, qosByte);
}

function buildPublishPacket(topic: string, payload: Uint8Array): Uint8Array<ArrayBuffer> {
  const topicBytes = encodeUtf8String(topic);
  const remLen = encodeRemainingLength(topicBytes.length + payload.length);
  return concatBytes(new Uint8Array([0x30, ...remLen]), topicBytes, payload);
}

function buildPingReqPacket(): Uint8Array<ArrayBuffer> {
  return new Uint8Array(new ArrayBuffer(2)).map((_, i) => (i === 0 ? 0xc0 : 0x00));
}

export class MqttWsClient {
  private ws: WebSocket | null = null;
  private brokerUrls: string[];
  private brokerIndex = 0;
  private clientId: string;
  private subscriptions = new Set<string>();
  private nextPacketId = 1;
  private rxBuffer: Uint8Array<ArrayBuffer> = new Uint8Array(new ArrayBuffer(0));
  private pingTimer: number | null = null;
  private reconnectTimer: number | null = null;
  private closed = false;
  private connected = false;
  private pingPaused = false;

  onConnected?: () => void;
  onDisconnected?: () => void;
  onMessage?: (topic: string, payload: Uint8Array) => void;
  onFatalError?: (reason: string) => void;

  constructor(prefix = 'croc', brokerUrls: string[] = PUBLIC_MQTT_BROKERS) {
    const rand = Math.random().toString(36).slice(2, 10);
    this.clientId = `${prefix}_${rand}_${Date.now().toString(36).slice(-4)}`;
    this.brokerUrls = brokerUrls;
  }

  get currentBrokerUrl(): string {
    return this.brokerUrls[this.brokerIndex] || this.brokerUrls[0] || '';
  }

  connect(): void {
    if (this.closed) return;
    this.tryBroker(0);
  }

  /**
   * Ensures connection & subscriptions stay alive after mobile wake-up or network switch.
   */
  ensureAlive(): void {
    if (this.closed) return;
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.connected) {
      try {
        this.ws.send(buildPingReqPacket());
      } catch {
        // ignore
      }
      return;
    }
    if (!this.ws || this.ws.readyState === WebSocket.CLOSED || this.ws.readyState === WebSocket.CLOSING) {
      if (this.reconnectTimer) {
        window.clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      this.tryBroker(0);
    }
  }

  private tryBroker(index: number): void {
    if (this.closed) return;
    if (index >= this.brokerUrls.length) {
      // Keep retrying in background if network flickered (every 3.5s)
      this.onFatalError?.('Không thể kết nối máy chủ chuyển tiếp WSS.');
      if (this.reconnectTimer) window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = window.setTimeout(() => {
        if (!this.closed) {
          this.tryBroker(0);
        }
      }, 3500);
      return;
    }

    this.brokerIndex = index;
    const url = this.brokerUrls[index];

    let opened = false;
    let connackReceived = false;
    this.rxBuffer = new Uint8Array(new ArrayBuffer(0));

    let ws: WebSocket;
    try {
      ws = new WebSocket(url, 'mqtt');
    } catch {
      this.tryBroker(index + 1);
      return;
    }
    ws.binaryType = 'arraybuffer';
    this.ws = ws;

    const watchdog = window.setTimeout(() => {
      if (!connackReceived && !this.closed) {
        try {
          ws.close();
        } catch {
          // ignore
        }
        this.tryBroker(index + 1);
      }
    }, 6500);

    ws.onopen = () => {
      opened = true;
      if (this.closed) {
        ws.close();
        return;
      }
      ws.send(buildConnectPacket(this.clientId));
    };

    ws.onmessage = (event) => {
      if (this.closed) return;
      const chunk =
        event.data instanceof ArrayBuffer
          ? new Uint8Array(event.data)
          : new Uint8Array(0);
      if (chunk.length === 0) return;

      this.rxBuffer = concatBytes(this.rxBuffer, chunk);
      this.drainRxBuffer(() => {
        if (!connackReceived) {
          connackReceived = true;
          this.connected = true;
          window.clearTimeout(watchdog);

          for (const topic of this.subscriptions) {
            this.sendSubscribe(topic);
          }

          if (this.pingTimer) window.clearInterval(this.pingTimer);
          this.pingTimer = window.setInterval(() => {
            if (!this.pingPaused && this.ws && this.ws.readyState === WebSocket.OPEN) {
              this.ws.send(buildPingReqPacket());
            }
          }, 20000);

          this.onConnected?.();
        }
      });
    };

    ws.onerror = () => {
      if (!opened && !this.closed) {
        window.clearTimeout(watchdog);
        this.tryBroker(index + 1);
      }
    };

    ws.onclose = () => {
      window.clearTimeout(watchdog);
      if (this.pingTimer) {
        window.clearInterval(this.pingTimer);
        this.pingTimer = null;
      }
      if (!connackReceived && !this.closed) {
        this.tryBroker(index + 1);
        return;
      }
      if (this.connected && !this.closed) {
        this.connected = false;
        this.onDisconnected?.();
        if (this.reconnectTimer) window.clearTimeout(this.reconnectTimer);
        this.reconnectTimer = window.setTimeout(() => {
          if (!this.closed) {
            this.tryBroker(this.brokerIndex);
          }
        }, 1200);
      }
    };
  }

  private drainRxBuffer(onConnack: () => void): void {
    while (this.rxBuffer.length >= 2) {
      let multiplier = 1;
      let remLen = 0;
      let offset = 1;
      let completeHeader = false;

      while (offset < this.rxBuffer.length && offset <= 4) {
        const digit = this.rxBuffer[offset];
        remLen += (digit & 0x7f) * multiplier;
        multiplier *= 128;
        offset += 1;
        if ((digit & 0x80) === 0) {
          completeHeader = true;
          break;
        }
      }

      if (!completeHeader) return;
      const totalLen = offset + remLen;
      if (this.rxBuffer.length < totalLen) return;

      const headerByte = this.rxBuffer[0];
      const packetType = headerByte >> 4;
      const body = this.rxBuffer.subarray(offset, totalLen);
      this.rxBuffer = this.rxBuffer.subarray(totalLen);

      if (packetType === 2) {
        if (body.length >= 2 && body[1] === 0x00) {
          onConnack();
        }
      } else if (packetType === 3) {
        const qos = (headerByte >> 1) & 0x03;
        if (body.length < 2) continue;
        const topicLen = (body[0] << 8) | body[1];
        if (body.length < 2 + topicLen) continue;
        const topic = decoder.decode(body.subarray(2, 2 + topicLen));
        let payloadStart = 2 + topicLen;
        if (qos > 0) {
          payloadStart += 2;
        }
        const payload = body.subarray(payloadStart);
        this.onMessage?.(topic, payload);
      }
    }
  }

  private sendSubscribe(topic: string): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const pid = this.nextPacketId++;
    if (this.nextPacketId > 65000) this.nextPacketId = 1;
    this.ws.send(buildSubscribePacket(pid, topic));
  }

  subscribe(topic: string): void {
    this.subscriptions.add(topic);
    if (this.connected) {
      this.sendSubscribe(topic);
    }
  }

  publishJson(topic: string, data: unknown): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const bytes = encoder.encode(JSON.stringify(data));
    this.ws.send(buildPublishPacket(topic, bytes));
  }

  publishBinary(topic: string, bytes: Uint8Array): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(buildPublishPacket(topic, bytes));
  }

  get bufferedAmount(): number {
    return this.ws ? this.ws.bufferedAmount : 0;
  }

  get isConnected(): boolean {
    return this.connected && this.ws?.readyState === WebSocket.OPEN;
  }

  setPingPaused(paused: boolean): void {
    this.pingPaused = paused;
  }

  close(): void {
    this.closed = true;
    this.connected = false;
    if (this.reconnectTimer) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.pingTimer) {
      window.clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
  }
}
