# webrtc-leak-detector

[![npm version](https://img.shields.io/npm/v/webrtc-leak-detector.svg)](https://www.npmjs.com/package/webrtc-leak-detector)
[![license](https://img.shields.io/npm/l/webrtc-leak-detector.svg)](./LICENSE)
[![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)

Zero-dependency **WebRTC IP leak detector** for the browser. It reveals the local and public IP addresses your browser exposes through WebRTC — even when you're behind a VPN or proxy.

> 🔎 **Want to just run the check without writing code?** Use the hosted, no-signup version at **[whatismytools.com/vpn-leak](https://whatismytools.com/vpn-leak)** — part of a free suite of 15 browser/network diagnostic tools.

## Why WebRTC leaks matter

WebRTC needs to know your IP addresses to establish peer-to-peer connections. To do that, the browser queries a STUN server and collects **ICE candidates** — and those candidates can contain your **real public IP**, bypassing a VPN tunnel entirely. A web page can read them silently with no permission prompt. This is the classic "VPN IP leak."

This library does exactly that lookup, then classifies what it finds.

## Install

```bash
npm install webrtc-leak-detector
```

## Usage

```ts
import { detectWebRTCLeak } from "webrtc-leak-detector";

const result = await detectWebRTCLeak();

console.log(result);
// {
//   publicIPs:      ["203.0.113.42"],
//   localIPs:       ["192.168.1.20"],
//   mdnsHostnames:  ["a1b2c3d4-....local"],
//   leak:           true
// }

if (result.leak) {
  console.warn("⚠️ WebRTC exposed a public IP:", result.publicIPs);
}
```

### Options

```ts
await detectWebRTCLeak({
  stunServers: ["stun:stun.l.google.com:19302"], // override STUN servers
  timeoutMs: 4000,                                // gathering timeout
});
```

## API

### `detectWebRTCLeak(options?): Promise<WebRTCLeakResult>`

| Field | Type | Description |
|-------|------|-------------|
| `publicIPs` | `string[]` | Routable public IPv4/IPv6 exposed via STUN — the actual leak risk. |
| `localIPs` | `string[]` | Private/local addresses (RFC1918, link-local, loopback). |
| `mdnsHostnames` | `string[]` | `*.local` mDNS hostnames modern browsers use to mask local IPs. |
| `leak` | `boolean` | `true` if any public IP was exposed. |

`options.stunServers?: string[]` — STUN servers to query (defaults to Google STUN).
`options.timeoutMs?: number` — abort gathering after N ms (default `4000`).

## Notes & caveats

- **Browser-only.** Requires `RTCPeerConnection`; throws in Node/SSR. Guard with `typeof window !== "undefined"`.
- **mDNS masking.** Recent Chrome/Firefox replace local IPs with `*.local` hostnames, so `localIPs` may be empty while `mdnsHostnames` is populated. This is expected and is a privacy *improvement*.
- **No public IP ≠ guaranteed safe.** A browser/VPN combo that blocks WebRTC entirely will report no leak, but absence of evidence isn't proof. For a full picture (DNS leak, IPv6 leak, fingerprint) use the [hosted suite](https://whatismytools.com/vpn-leak).

## Demo

Open [`demo/index.html`](./demo/index.html) in a browser (after `npm run build`) to see a live readout.

## License

MIT © [CodeWithEhtisham](https://github.com/CodeWithEhtisham). Built alongside [whatismytools.com](https://whatismytools.com).
