/**
 * webrtc-leak-check
 * Zero-dependency WebRTC IP leak detector for the browser.
 *
 * WebRTC gathers ICE candidates to establish peer connections. A server-
 * reflexive (`srflx`) candidate reveals your *public* IP as seen from the
 * outside — which can leak your real address even behind a VPN. `host`
 * candidates reveal local/private addresses. This library parses the ICE
 * candidates the browser produces and classifies exactly what is exposed.
 *
 * Live version (full browser/network suite): https://whatismytools.com/vpn-leak
 */

/** ICE candidate type per RFC 8445. */
export type CandidateType = "host" | "srflx" | "prflx" | "relay" | "unknown";

/** What kind of address a candidate carries. */
export type AddressKind = "ipv4" | "ipv6" | "mdns" | "unknown";

export interface ParsedCandidate {
  /** The connection address (IP or `*.local` mDNS hostname). */
  address: string;
  /** UDP/TCP port, or null if unparseable. */
  port: number | null;
  /** Candidate type — `srflx`/`prflx` expose the public IP (the leak). */
  type: CandidateType;
  /** Related address (`raddr`), present for srflx/relay candidates. */
  relatedAddress: string | null;
  /** Address classification. */
  kind: AddressKind;
  /** True for private/local/loopback addresses and mDNS hostnames. */
  isPrivate: boolean;
}

export interface WebRTCLeakResult {
  /** Routable public IPs exposed (from srflx/prflx/public host) — the real leak risk. */
  publicIPs: string[];
  /** Private/local IPs (RFC1918, link-local, loopback, ULA). */
  localIPs: string[];
  /** mDNS hostnames (`*.local`) modern browsers use to mask local IPs. */
  mdnsHostnames: string[];
  /** Public IPv6 addresses exposed (subset of `publicIPs`). */
  publicIPv6: string[];
  /** Every parsed candidate, for inspection/debugging. */
  candidates: ParsedCandidate[];
  /** True if any public IP was exposed. */
  leak: boolean;
}

export interface DetectOptions {
  /** STUN servers used to elicit server-reflexive candidates. */
  stunServers?: string[];
  /** Additional full ICE server entries (e.g. TURN with credentials). */
  iceServers?: RTCIceServer[];
  /** Abort gathering after this many ms (default 5000). */
  timeoutMs?: number;
}

/**
 * Diverse default STUN servers (not Google-only). More servers across
 * providers = more reliable candidate gathering and no single-vendor reliance.
 */
export const DEFAULT_STUN_SERVERS = [
  "stun:stun.cloudflare.com:3478",
  "stun:stun.l.google.com:19302",
  "stun:global.stun.twilio.com:3478",
];

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isPrivateIPv4(ip: string): boolean {
  const m = IPV4_RE.exec(ip);
  if (!m) return false;
  const o = m.slice(1).map(Number);
  if (o.some((n) => n < 0 || n > 255)) return false;
  return (
    o[0] === 10 ||
    (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
    (o[0] === 192 && o[1] === 168) ||
    (o[0] === 169 && o[1] === 254) || // link-local
    o[0] === 127 || // loopback
    o[0] === 0 // "this" network / 0.0.0.0
  );
}

function isValidIPv4(ip: string): boolean {
  const m = IPV4_RE.exec(ip);
  if (!m) return false;
  return m.slice(1).map(Number).every((n) => n >= 0 && n <= 255);
}

/** Handles full and compressed (`::`) IPv6 forms. */
function isPrivateIPv6(ip: string): boolean {
  const s = ip.toLowerCase();
  if (s === "::1" || s === "::") return true; // loopback / unspecified
  // fe80::/10 link-local
  if (/^fe[89ab]/.test(s)) return true;
  // fc00::/7 unique-local (fc/fd)
  if (/^f[cd]/.test(s)) return true;
  // IPv4-mapped ::ffff:a.b.c.d — classify by the embedded IPv4
  const mapped = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
  if (mapped) return isPrivateIPv4(mapped[1]);
  return false;
}

/** Loose IPv6 detector: at least one ':' and only hex/':'/'.' (for mapped v4). */
function looksLikeIPv6(s: string): boolean {
  return s.includes(":") && /^[0-9a-f:.]+$/i.test(s);
}

/**
 * Classify a connection address into its kind and whether it is private/local.
 * Pure function — exported for testing.
 */
export function classifyAddress(address: string): {
  kind: AddressKind;
  isPrivate: boolean;
} {
  const a = address.trim();
  if (/\.local$/i.test(a)) return { kind: "mdns", isPrivate: true };
  if (isValidIPv4(a)) return { kind: "ipv4", isPrivate: isPrivateIPv4(a) };
  if (looksLikeIPv6(a)) return { kind: "ipv6", isPrivate: isPrivateIPv6(a) };
  return { kind: "unknown", isPrivate: true };
}

/**
 * Parse an ICE candidate string by field position (RFC 8445), which is far
 * more robust than regex-scraping IPs. Returns null if it isn't a candidate.
 * Pure function — exported for testing.
 *
 * Format: `candidate:<foundation> <component> <transport> <priority>
 *          <address> <port> typ <type> [raddr <addr> rport <port>] ...`
 */
export function parseIceCandidate(candidate: string): ParsedCandidate | null {
  const str = candidate.trim().replace(/^(a=)?candidate:/i, "");
  const parts = str.split(/\s+/);
  if (parts.length < 8) return null;

  const address = parts[4];
  const portNum = parseInt(parts[5], 10);

  const typIdx = parts.indexOf("typ");
  const rawType = typIdx >= 0 ? parts[typIdx + 1] : undefined;
  const type: CandidateType =
    rawType === "host" ||
    rawType === "srflx" ||
    rawType === "prflx" ||
    rawType === "relay"
      ? rawType
      : "unknown";

  const raddrIdx = parts.indexOf("raddr");
  const relatedAddress = raddrIdx >= 0 ? parts[raddrIdx + 1] ?? null : null;

  const { kind, isPrivate } = classifyAddress(address);

  return {
    address,
    port: Number.isNaN(portNum) ? null : portNum,
    type,
    relatedAddress,
    kind,
    isPrivate,
  };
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
 * import { detectWebRTCLeak } from "webrtc-leak-check";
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

  const stunServers = options.stunServers ?? DEFAULT_STUN_SERVERS;
  const timeoutMs = options.timeoutMs ?? 5000;

  const iceServers: RTCIceServer[] = [
    ...stunServers.map((urls) => ({ urls })),
    ...(options.iceServers ?? []),
  ];

  const publicIPs = new Set<string>();
  const localIPs = new Set<string>();
  const mdnsHostnames = new Set<string>();
  const publicIPv6 = new Set<string>();
  const seen = new Set<string>();
  const candidates: ParsedCandidate[] = [];

  const pc = new PC({ iceServers });
  pc.createDataChannel("leak-probe"); // needed to trigger ICE gathering

  const ingest = (raw: string): void => {
    const parsed = parseIceCandidate(raw);
    if (!parsed) return;

    // de-dupe identical address+type combinations
    const key = `${parsed.address}|${parsed.type}`;
    if (!seen.has(key)) {
      seen.add(key);
      candidates.push(parsed);
    }

    if (parsed.kind === "mdns") {
      mdnsHostnames.add(parsed.address);
      return;
    }
    if (parsed.kind !== "ipv4" && parsed.kind !== "ipv6") return;

    if (parsed.isPrivate) {
      localIPs.add(parsed.address);
      return;
    }
    // Public address. A `relay` candidate's address is the TURN server, not
    // the user — exclude it from the leak set.
    if (parsed.type === "relay") return;
    publicIPs.add(parsed.address);
    if (parsed.kind === "ipv6") publicIPv6.add(parsed.address);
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
        publicIPv6: [...publicIPv6],
        candidates,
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
