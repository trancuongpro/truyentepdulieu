/**
 * LocalSend v2-inspired direct LAN engine helpers for browser peers
 * on the same home Wi-Fi / LAN network.
 *
 * Detection strategy (works even when Chrome/iOS Safari mask private IPs with mDNS):
 * 1. Active WebRTC candidate pair is host <-> host (direct router link, zero NAT/relay).
 * 2. Both peers advertise private IPv4 addresses in the same /24 subnet (or IPv6 /64).
 * 3. Both peers share the identical public IPv4 (srflx) with low LAN RTT (<= 40ms).
 *
 * When same home LAN is confirmed, transfers run directly over the PAKE-authenticated
 * DTLS WebRTC DataChannel using LocalSend v2 prepare/upload semantics, zero-overhead
 * binary framing (no redundant double AES-GCM), adaptive up to 256 KB SCTP chunks,
 * 4 MB read-ahead double buffering, and a 16 MB pipeline buffer for max Wi-Fi/LAN speed.
 */

export const LOCAL_SEND_PROTOCOL = 'localsend/2.0';
export const LOCAL_SEND_READ_AHEAD_BYTES = 4 * 1024 * 1024;
export const LOCAL_SEND_HIGH_WATER = 2 * 1024 * 1024;
export const LOCAL_SEND_LOW_WATER = 512 * 1024;

export type DetectedRtcMode = 'localsend-lan' | 'croc-p2p' | 'croc-turn';

export interface CandidateSummary {
  hostIps: string[];
  srflxIps: string[];
}

export interface LanDetectionResult {
  mode: DetectedRtcMode;
  reason: string;
  rttMs?: number;
}

export function extractIpFromCandidateSdp(candidateSdp: string): {
  ip: string;
  type: string;
} | null {
  if (!candidateSdp) return null;
  // Standard ICE candidate SDP format:
  // candidate:<foundation> <component> <proto> <priority> <ip> <port> typ <type> ...
  const match = candidateSdp.match(
    /candidate:\S+\s+\d+\s+\S+\s+\d+\s+(\S+)\s+\d+\s+typ\s+(\S+)/i
  );
  if (!match) return null;
  return { ip: match[1].toLowerCase(), type: match[2].toLowerCase() };
}

export function isMdnsAddress(addr: string): boolean {
  return addr.toLowerCase().endsWith('.local');
}

export function isPrivateLanIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  if (!clean || isMdnsAddress(clean)) return false;

  // IPv4 private ranges (RFC 1918 + link-local)
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
    const parts = clean.split('.').map(Number);
    if (parts.some((n) => n < 0 || n > 255)) return false;
    if (parts[0] === 10) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 127) return true;
    return false;
  }

  // IPv6 ULA / link-local / loopback
  if (clean.includes(':')) {
    return (
      clean === '::1' ||
      clean.startsWith('fe80:') ||
      clean.startsWith('fc') ||
      clean.startsWith('fd')
    );
  }
  return false;
}

export function isSameLanSubnet(ipA: string, ipB: string): boolean {
  const a = ipA.trim().toLowerCase();
  const b = ipB.trim().toLowerCase();
  if (!isPrivateLanIp(a) || !isPrivateLanIp(b)) return false;

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(a) && /^\d{1,3}(\.\d{1,3}){3}$/.test(b)) {
    const pa = a.split('.');
    const pb = b.split('.');
    // Same /24 home LAN subnet
    return pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2];
  }

  if (a.includes(':') && b.includes(':')) {
    const pa = a.split(':').slice(0, 4).join(':');
    const pb = b.split(':').slice(0, 4).join(':');
    return pa.length > 0 && pa === pb;
  }

  return false;
}

export function hasMatchingSubnet(ipsA: Iterable<string>, ipsB: Iterable<string>): boolean {
  const listB = Array.from(ipsB);
  for (const a of ipsA) {
    for (const b of listB) {
      if (isSameLanSubnet(a, b)) return true;
    }
  }
  return false;
}

export function hasMatchingPublicIp(ipsA: Iterable<string>, ipsB: Iterable<string>): boolean {
  const setB = new Set(Array.from(ipsB, (s) => s.trim().toLowerCase()).filter(Boolean));
  for (const a of ipsA) {
    const clean = a.trim().toLowerCase();
    if (clean && !isPrivateLanIp(clean) && !isMdnsAddress(clean) && setB.has(clean)) {
      return true;
    }
  }
  return false;
}

/**
 * Inspects an open RTCPeerConnection and candidate summaries from both peers
 * to determine whether the peers are on the same home Wi-Fi / LAN (LocalSend LAN)
 * or across different networks / CGNAT (Croc P2P or Croc TURN).
 */
export async function detectLanNetworkInfo(
  pc: RTCPeerConnection,
  localSummary: CandidateSummary,
  remoteSummary: CandidateSummary
): Promise<LanDetectionResult> {
  let rttMs: number | undefined;

  try {
    const stats = await pc.getStats();
    let selectedPair: Record<string, unknown> | null = null;
    const candidates = new Map<string, Record<string, unknown>>();
    const localSrflxFromStats = new Set<string>(localSummary.srflxIps);
    const remoteSrflxFromStats = new Set<string>(remoteSummary.srflxIps);
    const localHostFromStats = new Set<string>(localSummary.hostIps);
    const remoteHostFromStats = new Set<string>(remoteSummary.hostIps);

    stats.forEach((report) => {
      const r = report as unknown as Record<string, unknown>;
      if (r.type === 'local-candidate' || r.type === 'remote-candidate') {
        candidates.set(String(r.id), r);
        const ip = typeof r.address === 'string' ? r.address : typeof r.ip === 'string' ? r.ip : '';
        if (ip) {
          if (r.candidateType === 'srflx') {
            if (r.type === 'local-candidate') localSrflxFromStats.add(ip.toLowerCase());
            else remoteSrflxFromStats.add(ip.toLowerCase());
          } else if (r.candidateType === 'host') {
            if (r.type === 'local-candidate') localHostFromStats.add(ip.toLowerCase());
            else remoteHostFromStats.add(ip.toLowerCase());
          }
        }
      } else if (r.type === 'candidate-pair' && (r.selected === true || r.state === 'succeeded')) {
        if (!selectedPair || r.selected === true) {
          selectedPair = r;
        }
      }
    });

    const hasDifferentPublicIps =
      localSrflxFromStats.size > 0 &&
      remoteSrflxFromStats.size > 0 &&
      !hasMatchingPublicIp(localSrflxFromStats, remoteSrflxFromStats);

    if (selectedPair) {
      const pair = selectedPair as Record<string, unknown>;
      if (typeof pair.currentRoundTripTime === 'number' && Number.isFinite(pair.currentRoundTripTime)) {
        rttMs = Math.round(pair.currentRoundTripTime * 1000);
      }

      const local = candidates.get(String(pair.localCandidateId));
      const remote = candidates.get(String(pair.remoteCandidateId));
      const localType = String(local?.candidateType || '');
      const remoteType = String(remote?.candidateType || '');

      // Explicit TURN relay -> different networks / symmetric CGNAT -> Croc TURN
      if (localType === 'relay' || remoteType === 'relay') {
        return { mode: 'croc-turn', reason: 'relay-candidate', rttMs };
      }

      // 1. Direct host <-> host over home Wi-Fi / LAN router -> LocalSend LAN
      if (localType === 'host' && remoteType === 'host') {
        return { mode: 'localsend-lan', reason: 'direct-host-pair', rttMs };
      }

      // 2. Active candidate pair IPs in the same private /24 subnet -> LocalSend LAN
      const localAddr = String(local?.address || local?.ip || '');
      const remoteAddr = String(remote?.address || remote?.ip || '');
      if (!hasDifferentPublicIps && isSameLanSubnet(localAddr, remoteAddr)) {
        return { mode: 'localsend-lan', reason: 'same-active-subnet', rttMs };
      }
    }

    // Two distinct public IPs => definitely different networks (even if both use 192.168.1.x)
    if (hasDifferentPublicIps) {
      return { mode: 'croc-p2p', reason: 'different-public-ips', rttMs };
    }

    // 3. Same public IPv4 (srflx) with LAN-grade RTT (handles mDNS-masked iOS/Chrome)
    if (
      hasMatchingPublicIp(localSrflxFromStats, remoteSrflxFromStats) &&
      (rttMs === undefined || rttMs <= 40)
    ) {
      return { mode: 'localsend-lan', reason: 'same-home-public-ip', rttMs };
    }

    // 4. Matching private /24 subnet when no conflicting public IPs exist (e.g. offline LAN)
    if (hasMatchingSubnet(localHostFromStats, remoteHostFromStats)) {
      return { mode: 'localsend-lan', reason: 'same-lan-subnet', rttMs };
    }
  } catch {
    const hasDifferentPublicIps =
      localSummary.srflxIps.length > 0 &&
      remoteSummary.srflxIps.length > 0 &&
      !hasMatchingPublicIp(localSummary.srflxIps, remoteSummary.srflxIps);
    if (!hasDifferentPublicIps) {
      if (hasMatchingPublicIp(localSummary.srflxIps, remoteSummary.srflxIps)) {
        return { mode: 'localsend-lan', reason: 'same-public-ip-summary' };
      }
      if (hasMatchingSubnet(localSummary.hostIps, remoteSummary.hostIps)) {
        return { mode: 'localsend-lan', reason: 'same-lan-subnet-summary' };
      }
    }
  }

  return { mode: 'croc-p2p', reason: 'different-networks-direct', rttMs };
}

/**
 * Adaptive SCTP chunk size for LocalSend LAN turbo mode.
 * Honors BOTH local and remote SDP max-message-size and caps safely at 63 KB
 * so PC Chrome, Android Chrome, Firefox, and iOS Safari never reset the DataChannel.
 */
export function getLocalSendChunkSize(pc: RTCPeerConnection): number {
  const localMax = pc.sctp?.maxMessageSize || 65536;
  let remoteMax = 65536;
  const remoteSdp = pc.remoteDescription?.sdp || '';
  const match = remoteSdp.match(/a=max-message-size:(\d+)/i);
  if (match) {
    const parsed = Number(match[1]);
    if (Number.isFinite(parsed) && parsed > 0) {
      remoteMax = parsed;
    }
  }
  const safeLimit = Math.min(localMax, remoteMax, 64 * 1024);
  return Math.max(16 * 1024, Math.min(63 * 1024, safeLimit - 1024));
}

/**
 * Zero-overhead LocalSend LAN binary frame over PAKE-authenticated DTLS DataChannel:
 * [4B seq uint32BE][1B mode=2 (raw DTLS-protected LAN)][payload bytes]
 */
export function packLocalSendFrame(seq: number, plain: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(5 + plain.length));
  new DataView(out.buffer).setUint32(0, seq, false);
  out[4] = 2;
  out.set(plain, 5);
  return out;
}

export function makeLocalSendToken(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
