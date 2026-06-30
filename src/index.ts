/**
 * webrtc-leak-detector
 * Zero-dependency WebRTC IP leak detector for the browser.
 *
 * WebRTC can expose your real local and public IP addresses to a web page
 * even when you are behind a VPN or proxy, by gathering ICE candidates from
 * a STUN server. This library surfaces exactly what leaks.
 *
 * Live version (full browser/network suite): https://whatismytools.com/vpn-leak
 */

export interface WebRTCLeakResult {
  /** Public (routable) IPv4/IPv6 addresses exposed via STUN — the real leak risk. */
  publicIPs: string[];
  /** Private/local IPv4 addresses (RFC1918, link-local, loopback). */
  localIPs: string[];
  /** mDNS hostnames (e.g. `abcd-1234.local`) used by browsers to mask local IPs. */
  mdnsHostnames: string[];
  /** Whether at least one public IP was exposed (a potential leak behind a VPN). */
  leak: boolean;
}

export interface DetectOptions {
  /** STUN servers used to elicit server-reflexive candidates. */
  stunServers?: string[];
  /** Abort gathering after this many ms (default 4000). */
  timeoutMs?: number;
}

const DEFAULT_STUN = [
  "stun:stun.l.google.com:19302",
  "stun:stun1.l.google.com:19302",
];

const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
// Matches reasonably complete IPv6 forms found in ICE candidate lines.
const IPV6_RE = /\b(?:[a-f0-9]{1,4}:){2,7}[a-f0-9]{1,4}\b/i;
const MDNS_RE = /\b[a-f0-9-]+\.local\b/i;

function isPrivateIPv4(ip: string): boolean {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  return (
    p[0] === 10 ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 169 && p[1] === 254) || // link-local
    p[0] === 127 // loopback
  );
}

function isPrivateIPv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  return (
    lower === "::1" || // loopback
    lower.startsWith("fe80") || // link-local
    lower.startsWith("fc") || // unique local
    lower.startsWith("fd")
  );
}

function getRTCPeerConnection(): typeof RTCPeerConnection | undefined {
  if (typeof window === "undefined") return undefined;
  return (
    window.RTCPeerConnection ||
    (window as any).webkitRTCPeerConnection ||
    (window as any).mozRTCPeerConnection
  );
}

/**
 * Run a WebRTC leak check and resolve with the IPs/hostnames the browser exposed.
 *
 * @example
 * ```ts
 * import { detectWebRTCLeak } from "webrtc-leak-detector";
 * const result = await detectWebRTCLeak();
 * if (result.leak) console.warn("WebRTC exposed public IPs:", result.publicIPs);
 * ```
 */
export async function detectWebRTCLeak(
  options: DetectOptions = {}
): Promise<WebRTCLeakResult> {
  const PC = getRTCPeerConnection();
  if (!PC) {
    throw new Error(
      "WebRTC (RTCPeerConnection) is not available in this environment."
    );
  }

  const stunServers = options.stunServers ?? DEFAULT_STUN;
  const timeoutMs = options.timeoutMs ?? 4000;

  const publicIPs = new Set<string>();
  const localIPs = new Set<string>();
  const mdnsHostnames = new Set<string>();

  const pc = new PC({
    iceServers: stunServers.map((urls) => ({ urls })),
  });

  // A data channel is required to trigger ICE gathering.
  pc.createDataChannel("leak-probe");

  const ingest = (candidate: string): void => {
    const mdns = candidate.match(MDNS_RE);
    if (mdns) mdnsHostnames.add(mdns[0]);

    const v4 = candidate.match(IPV4_RE);
    if (v4 && v4[0] !== "0.0.0.0") {
      if (isPrivateIPv4(v4[0])) localIPs.add(v4[0]);
      else publicIPs.add(v4[0]);
      return;
    }

    const v6 = candidate.match(IPV6_RE);
    if (v6) {
      if (isPrivateIPv6(v6[0])) localIPs.add(v6[0]);
      else publicIPs.add(v6[0]);
    }
  };

  return new Promise<WebRTCLeakResult>((resolve) => {
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        pc.close();
      } catch {
        /* ignore */
      }
      resolve({
        publicIPs: [...publicIPs],
        localIPs: [...localIPs],
        mdnsHostnames: [...mdnsHostnames],
        leak: publicIPs.size > 0,
      });
    };

    const timer = setTimeout(finish, timeoutMs);

    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        finish(); // null candidate => gathering complete
        return;
      }
      ingest(event.candidate.candidate);
    };

    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") finish();
    };

    pc.createOffer()
      .then((offer) => pc.setLocalDescription(offer))
      .catch(() => finish());
  });
}

export default detectWebRTCLeak;
