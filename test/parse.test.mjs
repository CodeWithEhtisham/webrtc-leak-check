import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseIceCandidate,
  classifyAddress,
} from "../dist/index.js";

test("classifyAddress: public IPv4", () => {
  assert.deepEqual(classifyAddress("203.0.113.42"), {
    kind: "ipv4",
    isPrivate: false,
  });
});

test("classifyAddress: private IPv4 ranges", () => {
  for (const ip of ["10.0.0.1", "172.16.5.9", "192.168.1.1", "169.254.1.1", "127.0.0.1"]) {
    assert.equal(classifyAddress(ip).isPrivate, true, ip);
  }
});

test("classifyAddress: mDNS hostname", () => {
  assert.deepEqual(classifyAddress("a1b2c3d4-e5f6.local"), {
    kind: "mdns",
    isPrivate: true,
  });
});

test("classifyAddress: public IPv6 (full and compressed)", () => {
  assert.deepEqual(classifyAddress("2001:db8:85a3::8a2e:370:7334"), {
    kind: "ipv6",
    isPrivate: false,
  });
  assert.equal(classifyAddress("2606:4700:4700::1111").kind, "ipv6");
  assert.equal(classifyAddress("2606:4700:4700::1111").isPrivate, false);
});

test("classifyAddress: private/link-local IPv6 (compressed)", () => {
  assert.equal(classifyAddress("::1").isPrivate, true); // loopback
  assert.equal(classifyAddress("fe80::1ff:fe23:4567:890a").isPrivate, true); // link-local
  assert.equal(classifyAddress("fd12:3456:789a:1::1").isPrivate, true); // ULA
});

test("classifyAddress: IPv4-mapped IPv6", () => {
  assert.equal(classifyAddress("::ffff:192.168.0.1").isPrivate, true);
  assert.equal(classifyAddress("::ffff:8.8.8.8").isPrivate, false);
});

test("parseIceCandidate: srflx exposes public IP (the leak)", () => {
  const c = parseIceCandidate(
    "candidate:842163049 1 udp 1677729535 203.0.113.42 51501 typ srflx raddr 0.0.0.0 rport 51501 generation 0"
  );
  assert.equal(c.type, "srflx");
  assert.equal(c.address, "203.0.113.42");
  assert.equal(c.port, 51501);
  assert.equal(c.relatedAddress, "0.0.0.0");
  assert.equal(c.isPrivate, false);
  assert.equal(c.kind, "ipv4");
});

test("parseIceCandidate: host candidate with local IP", () => {
  const c = parseIceCandidate(
    "candidate:1 1 UDP 2130706431 192.168.1.20 54321 typ host"
  );
  assert.equal(c.type, "host");
  assert.equal(c.isPrivate, true);
});

test("parseIceCandidate: host candidate with mDNS hostname", () => {
  const c = parseIceCandidate(
    "candidate:1 1 udp 2113937151 abcd1234-5678.local 60000 typ host generation 0"
  );
  assert.equal(c.kind, "mdns");
  assert.equal(c.isPrivate, true);
});

test("parseIceCandidate: IPv6 host candidate", () => {
  const c = parseIceCandidate(
    "candidate:2 1 udp 2130706430 2001:db8::1 54322 typ host"
  );
  assert.equal(c.kind, "ipv6");
  assert.equal(c.address, "2001:db8::1");
});

test("parseIceCandidate: relay candidate parsed (TURN server addr)", () => {
  const c = parseIceCandidate(
    "candidate:4 1 udp 16777215 198.51.100.7 49999 typ relay raddr 203.0.113.42 rport 51501"
  );
  assert.equal(c.type, "relay");
  assert.equal(c.address, "198.51.100.7");
});

test("parseIceCandidate: tolerates a= prefix", () => {
  const c = parseIceCandidate(
    "a=candidate:1 1 udp 2130706431 10.0.0.1 5000 typ host"
  );
  assert.equal(c.address, "10.0.0.1");
});

test("parseIceCandidate: returns null for non-candidate strings", () => {
  assert.equal(parseIceCandidate(""), null);
  assert.equal(parseIceCandidate("not a candidate"), null);
  assert.equal(parseIceCandidate("candidate:1 1 udp"), null);
});
