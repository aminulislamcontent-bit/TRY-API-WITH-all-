/**
 * SSRF protection for upstream targets (Phase 4 hardening; IPv6 transition
 * coverage completed in the 2026-12-27 security remediation).
 *
 * Blocks:
 * - Loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10),
 *   private (10/8, 172.16/12, 192.168/16, ULA fc00::/7)
 * - Cloud metadata endpoints (169.254.169.254, 100.100.100.200, fd00:ec2::254)
 * - Multicast (224.0.0.0/4, ff00::/8) and reserved/non-global ranges
 * - IPv4-embedded IPv6 transition forms, classified by their embedded IPv4
 *   with exactly the same rules as a native IPv4 literal:
 *     ::a.b.c.d (IPv4-compatible ::/96), ::ffff:a.b.c.d (mapped),
 *     ::ffff:0:a.b.c.d (translated) and other zero/ff high-96-bit spellings,
 *     NAT64 64:ff9b::/96 and local-use 64:ff9b:1::/48, 6to4 2002::/16,
 *     ISATAP interface identifiers (…:0:5efe:a.b.c.d)
 * - Unusual IPv4 encodings (decimal, hex, octal) — WHATWG URL parsing
 *   normalises these to dotted-quad before we classify, and we assert that
 *   in tests (http://2130706433/ -> 127.0.0.1)
 *
 * IPv6 classification is byte-based: addresses are parsed into a canonical
 * 16-byte form first, so no notation (compressed, expanded, dotted, hex)
 * can slip a blocked embedded IPv4 past the classifier. String-prefix
 * checks are never used to approve an address.
 *
 * Explicit IPv6 address policy:
 * - ALWAYS blocked (even with allowPrivate): unspecified ::, loopback ::1,
 *   multicast ff00::/8, link-local fe80::/10, site-local fec0::/10,
 *   discard-only 100::/64, Teredo 2001::/32, benchmarking 2001:2::/48,
 *   AMT 2001:3::/32, ORCHID 2001:20::/28, documentation 2001:db8::/32,
 *   SRv6 SIDs 5f00::/16, and any transition form embedding an always-blocked
 *   IPv4 (metadata/link-local/CGNAT/reserved/multicast/documentation).
 * - Blocked unless allowPrivate: ULA fc00::/7, transition forms embedding a
 *   private/loopback IPv4, and anything outside global unicast 2000::/3.
 *
 * allowPrivate:true is only for explicitly authorized local-AI integrations
 * (Ollama/vLLM/LM Studio/custom GPU on loopback or RFC1918). Even then,
 * link-local, metadata, multicast and reserved ranges stay blocked — a
 * metadata endpoint is never a legitimate local model server.
 *
 * All targets are validated AGAINST RESOLVED ADDRESSES (not just hostnames),
 * and callers must pin the validated address for the actual connection (see
 * safeFetch / outboundTransport) to prevent DNS rebinding between check
 * and use. Every resolved address is validated: a mixed public/private DNS
 * answer fails closed.
 */
import net from "net";
import dns from "dns/promises";

// Cloud instance metadata endpoints — always blocked.
const METADATA_HOSTS = new Set([
  "169.254.169.254", // AWS/GCP/Azure/DigitalOcean
  "100.100.100.200", // Alibaba Cloud
  "fd00:ec2::254", // AWS IMDSv6
  "metadata.google.internal",
  "metadata.goog"
]);

export interface SsrfCheckOptions {
  /** allow loopback + RFC1918 + ULA (local-AI integrations only). */
  allowPrivate?: boolean;
  /** allow http:// in addition to https://. */
  allowHttp?: boolean;
}

type Classified = { ok: boolean; reason?: string };

/** Strict dotted-decimal IPv4 parse. Returns null for anything else. */
export function parseIpv4ToBytes(ip: string): Uint8Array | null {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return null;
  const bytes = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^(0|[1-9]\d*)$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (n > 255) return null;
    bytes[i] = n;
  }
  return bytes;
}

export function ipv4BytesToString(b: Uint8Array): string {
  return `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
}

/**
 * Parse an IPv6 literal (compressed, expanded, dotted-quad tail, any case)
 * into canonical 16 bytes. Returns null for malformed input, including
 * zone IDs (`fe80::1%eth0`), which are never accepted for SSRF purposes.
 */
export function parseIpv6ToBytes(raw: string): Uint8Array | null {
  let s = String(raw || "").trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (!s || s.includes("%")) return null;

  // Expand a dotted-quad tail into two hex groups first.
  if (s.includes(".")) {
    const lastColon = s.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4 = parseIpv4ToBytes(s.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  if (!/^[0-9a-f:]+$/.test(s)) return null;

  const dbl = s.split("::");
  if (dbl.length > 2) return null;
  const parseGroups = (text: string): number[] | null => {
    if (text === "") return [];
    const out: number[] = [];
    for (const g of text.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  let groups: number[];
  if (dbl.length === 2) {
    const left = parseGroups(dbl[0]);
    const right = parseGroups(dbl[1]);
    if (!left || !right) return null;
    const explicit = left.length + right.length;
    if (explicit >= 8) return null; // "::" must compress at least one group
    groups = [...left, ...new Array<number>(8 - explicit).fill(0), ...right];
  } else {
    const all = parseGroups(s);
    if (!all || all.length !== 8) return null;
    groups = all;
  }
  if (groups.length !== 8) return null;
  const bytes = new Uint8Array(16);
  groups.forEach((g, i) => {
    bytes[i * 2] = (g >> 8) & 0xff;
    bytes[i * 2 + 1] = g & 0xff;
  });
  return bytes;
}

export function ipv6BytesToString(b: Uint8Array): string {
  const groups: string[] = [];
  for (let i = 0; i < 8; i++) groups.push(((b[i * 2] << 8) | b[i * 2 + 1]).toString(16));
  return groups.join(":");
}

function groupsOf(b: Uint8Array): number[] {
  const out: number[] = [];
  for (let i = 0; i < 8; i++) out.push((b[i * 2] << 8) | b[i * 2 + 1]);
  return out;
}

export interface EmbeddedIpv4 {
  ip: string;
  bytes: Uint8Array;
  kind:
    | "ipv4-compatible"
    | "ipv4-mapped"
    | "ipv4-translated"
    | "nat64-well-known"
    | "nat64-local-use"
    | "6to4"
    | "isatap";
}

/**
 * Extract an embedded IPv4 from an IPv6 address, if the address uses a
 * known IPv4-embedding transition form. Byte-based; notation-independent.
 */
export function extractEmbeddedIpv4(raw: string | Uint8Array): EmbeddedIpv4 | null {
  const b = typeof raw === "string" ? parseIpv6ToBytes(raw) : raw;
  if (!b || b.length !== 16) return null;
  const g = groupsOf(b);
  const last4 = (): EmbeddedIpv4["bytes"] => b.slice(12, 16);
  const mk = (kind: EmbeddedIpv4["kind"], bytes: Uint8Array): EmbeddedIpv4 => ({
    ip: ipv4BytesToString(bytes),
    bytes,
    kind
  });

  // Addresses whose high 96 bits are all zero except optionally one 0xffff
  // group: IPv4-compatible ::/96, IPv4-mapped ::ffff:0:0/96, IPv4-translated
  // ::ffff:0:0:0/96 spellings. Any such address is non-global by construction,
  // and its last 32 bits are an embedded IPv4 destination.
  const ffffGroups = [0, 1, 2, 3, 4, 5].filter((i) => g[i] === 0xffff);
  const otherHighZero = [0, 1, 2, 3, 4, 5].every((i) => g[i] === 0 || g[i] === 0xffff);
  if (otherHighZero && ffffGroups.length <= 1) {
    if (ffffGroups.length === 0) return mk("ipv4-compatible", last4());
    if (ffffGroups[0] === 5) return mk("ipv4-mapped", last4());
    return mk("ipv4-translated", last4());
  }

  // NAT64 well-known prefix 64:ff9b::/96 — IPv4 in the low 32 bits.
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return mk("nat64-well-known", last4());
  }
  // NAT64 local-use prefix 64:ff9b:1::/48 — IPv4 in bits 48..79 (RFC 6052).
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) {
    return mk("nat64-local-use", b.slice(6, 10));
  }
  // 6to4 2002::/16 — IPv4 in bits 16..47.
  if (g[0] === 0x2002) {
    return mk("6to4", b.slice(2, 6));
  }
  // ISATAP interface identifier 0000:5efe:a.b.c.d in the low 64 bits.
  if (g[4] === 0x0000 && g[5] === 0x5efe) {
    return mk("isatap", last4());
  }
  return null;
}

/**
 * Unwrap any IPv4-embedded IPv6 literal to its embedded IPv4 so the same
 * always-block rules apply. Retained name for backward compatibility;
 * covers mapped, translated, compatible, NAT64, 6to4 and ISATAP forms.
 */
export function unwrapMappedIpv4(host: string): { ip: string; mapped: boolean } {
  return unwrapEmbeddedIpv4(host);
}

export function unwrapEmbeddedIpv4(host: string): { ip: string; mapped: boolean } {
  const embedded = extractEmbeddedIpv4(host);
  if (embedded) return { ip: embedded.ip, mapped: true };
  return { ip: host, mapped: false };
}

function classifyIpv4Bytes(b: Uint8Array, allowPrivate: boolean): Classified {
  const [a, c] = [b[0], b[1]];
  const dotted = ipv4BytesToString(b);
  if (dotted === "169.254.169.254" || dotted === "100.100.100.200") {
    return { ok: false, reason: "cloud metadata endpoint" };
  }
  if (a === 169 && c === 254) return { ok: false, reason: "link-local / metadata address" };
  if (a === 100 && c >= 64 && c <= 127) return { ok: false, reason: "CGNAT / cloud metadata range" };
  if (a === 0) return { ok: false, reason: "reserved 'this network' range" };
  if (a === 192 && c === 0 && b[2] === 0) return { ok: false, reason: "IETF protocol assignments" };
  if (a === 192 && c === 0 && b[2] === 2) return { ok: false, reason: "documentation range (TEST-NET-1)" };
  if (a === 198 && c === 51 && b[2] === 100) return { ok: false, reason: "documentation range (TEST-NET-2)" };
  if (a === 203 && c === 0 && b[2] === 113) return { ok: false, reason: "documentation range (TEST-NET-3)" };
  if (a === 198 && (c === 18 || c === 19)) return { ok: false, reason: "benchmarking range" };
  if (a >= 224 && a <= 239) return { ok: false, reason: "multicast range" };
  if (a >= 240) return { ok: false, reason: "reserved range" };
  if (allowPrivate) return { ok: true };
  if (a === 127) return { ok: false, reason: "loopback address" };
  if (a === 10) return { ok: false, reason: "private address" };
  if (a === 172 && c >= 16 && c <= 31) return { ok: false, reason: "private address" };
  if (a === 192 && c === 168) return { ok: false, reason: "private address" };
  return { ok: true };
}

function bytesEqual(b: Uint8Array, expected: number[]): boolean {
  return b.length === expected.length && expected.every((v, i) => b[i] === v);
}

function classifyIpv6Bytes(b: Uint8Array, allowPrivate: boolean): Classified {
  const g = groupsOf(b);

  // Always-blocked exact/prefix classes (byte comparisons only).
  if (b.every((x) => x === 0)) return { ok: false, reason: "unspecified address" };
  if (bytesEqual(b, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])) {
    return { ok: false, reason: "loopback address" };
  }
  if (g[0] === 0xfd00 && g[1] === 0x0ec2 && g[7] === 0x0254 && g.slice(2, 7).every((x) => x === 0)) {
    return { ok: false, reason: "cloud metadata endpoint" }; // fd00:ec2::254 (AWS IMDSv6)
  }
  if (b[0] === 0xff) return { ok: false, reason: "multicast address" };
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return { ok: false, reason: "link-local address" };
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0xc0) return { ok: false, reason: "site-local (deprecated) address" };
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) {
    return { ok: false, reason: "discard-only prefix (100::/64)" };
  }
  if (g[0] === 0x2001 && g[1] === 0x0000) return { ok: false, reason: "Teredo transition prefix (2001::/32)" };
  if (g[0] === 0x2001 && g[1] === 0x0002 && g[2] === 0) return { ok: false, reason: "benchmarking prefix (2001:2::/48)" };
  if (g[0] === 0x2001 && g[1] === 0x0003) return { ok: false, reason: "AMT prefix (2001:3::/32)" };
  if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x0020) return { ok: false, reason: "ORCHID prefix (2001:20::/28)" };
  if (g[0] === 0x2001 && g[1] === 0xdb8) return { ok: false, reason: "documentation prefix (2001:db8::/32)" };
  if (g[0] === 0x5f00) return { ok: false, reason: "SRv6 SIDs prefix (5f00::/16)" };

  // IPv4-embedded transition forms are classified by the embedded IPv4 with
  // the identical policy — this is what stops ::169.254.169.254, mapped,
  // translated and NAT64 spellings of private/metadata destinations.
  const embedded = extractEmbeddedIpv4(b);
  if (embedded) {
    const res = classifyIpv4Bytes(embedded.bytes, allowPrivate);
    if (!res.ok) return { ok: false, reason: `${res.reason} (embedded IPv4 ${embedded.ip} via ${embedded.kind})` };
    return { ok: true };
  }

  // ULA fc00::/7 is private space: allowed only under the local-AI opt-in.
  if ((b[0] & 0xfe) === 0xfc) {
    return allowPrivate ? { ok: true } : { ok: false, reason: "private (ULA) address" };
  }
  if (allowPrivate) return { ok: true };

  // Everything else must be global unicast (2000::/3).
  if ((b[0] & 0xe0) !== 0x20) return { ok: false, reason: "non-global/reserved IPv6 address" };
  return { ok: true };
}

/**
 * Classify a single IP address. IPv6 transition forms are unwrapped
 * internally, so callers cannot accidentally approve an embedded private
 * IPv4 by passing the IPv6 spelling. "Always-block" classes are refused
 * regardless of allowPrivate.
 */
export function classifyAddress(ip: string, opts: SsrfCheckOptions = {}): Classified {
  const allowPrivate = opts.allowPrivate === true;
  const v4 = parseIpv4ToBytes(String(ip || ""));
  if (v4) return classifyIpv4Bytes(v4, allowPrivate);
  if (net.isIP(ip) === 4) {
    // Defensive: net.isIP accepted a form parseIpv4ToBytes did not (should
    // not happen for dotted-quad); fail closed rather than guess.
    return { ok: false, reason: "unparseable IPv4 address" };
  }
  const v6 = parseIpv6ToBytes(String(ip || ""));
  if (v6) return classifyIpv6Bytes(v6, allowPrivate);
  return { ok: false, reason: "not an ip address" };
}

/**
 * Synchronous lexical check (no DNS): scheme, credentials, host rules and
 * IP-literal classification. Use for cheap early rejection — callers that
 * connect must ALSO go through the pinned outbound transport or checkUpstreamUrl.
 */
export function checkUpstreamUrlSyntax(
  rawUrl: string,
  opts: SsrfCheckOptions = {}
): { ok: boolean; reason?: string; normalizedUrl?: string } {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) return { ok: false, reason: "empty url" };
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return { ok: false, reason: "invalid url" };
  }
  if (u.protocol === "http:") {
    // Plain http is blocked only when a caller explicitly forbids it
    // (local-AI runners and legacy callers rely on the permissive default).
    if (opts.allowHttp === false) return { ok: false, reason: "http protocol is not allowed" };
  } else if (u.protocol !== "https:") {
    return { ok: false, reason: "unsupported protocol" };
  }
  // Block basic auth credentials entirely — they invite log/redirect leaks.
  if (u.username || u.password) return { ok: false, reason: "embedded credentials are not allowed" };

  let hostname = u.hostname;
  if (hostname.startsWith("[") && hostname.endsWith("]")) hostname = hostname.slice(1, -1);
  hostname = hostname.toLowerCase();
  if (!hostname) return { ok: false, reason: "invalid host" };
  if (hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local")) {
    return { ok: false, reason: "loopback or local network address" };
  }
  if (hostname === "metadata.google.internal" || hostname.endsWith(".internal")) {
    return { ok: false, reason: "cloud metadata endpoint" };
  }
  if (METADATA_HOSTS.has(hostname)) return { ok: false, reason: "cloud metadata endpoint" };

  // IP literals (v4, v6, and every IPv4-embedded IPv6 spelling) are
  // classified byte-wise; the URL parser has already normalised exotic
  // IPv4 encodings (decimal/hex/octal) to dotted-quad.
  if (net.isIP(hostname) !== 0 || parseIpv6ToBytes(hostname)) {
    const res = classifyAddress(hostname, opts);
    if (!res.ok) return { ok: false, reason: res.reason || "blocked address" };
    return { ok: true, normalizedUrl: u.toString() };
  }
  // Hostname is a domain — DNS resolution is performed by the outbound
  // transport, which validates every resolved address and pins it.
  return { ok: true, normalizedUrl: u.toString() };
}

/** Resolve a hostname and validate EVERY returned address (SSRF). */
export async function resolveAndValidateHost(
  hostname: string,
  opts: SsrfCheckOptions = {},
  resolver?: (host: string) => Promise<string[]>
): Promise<{ ok: true; addresses: string[] } | { ok: false; reason: string }> {
  const bare = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;

  const v4 = parseIpv4ToBytes(bare);
  if (v4) {
    const res = classifyIpv4Bytes(v4, opts.allowPrivate === true);
    if (!res.ok) return { ok: false, reason: res.reason || "blocked address" };
    return { ok: true, addresses: [ipv4BytesToString(v4)] };
  }
  const v6 = parseIpv6ToBytes(bare);
  if (v6) {
    const res = classifyIpv6Bytes(v6, opts.allowPrivate === true);
    if (!res.ok) return { ok: false, reason: res.reason || "blocked address" };
    return { ok: true, addresses: [ipv6BytesToString(v6)] };
  }
  if (net.isIP(bare) !== 0) {
    // net.isIP accepted something the strict parsers did not — fail closed.
    return { ok: false, reason: "unparseable ip literal" };
  }

  const lowerBare = bare.toLowerCase();
  if (lowerBare === "localhost" || lowerBare.endsWith(".localhost") || lowerBare.endsWith(".local") || lowerBare.endsWith(".internal")) {
    return { ok: false, reason: "loopback or local network address" };
  }
  let addresses: string[];
  try {
    addresses = resolver
      ? await resolver(bare)
      : (await dns.lookup(bare, { all: true, verbatim: true })).map((r) => r.address);
  } catch (err: any) {
    return { ok: false, reason: `dns lookup failed: ${err?.code || err?.message || "unknown"}` };
  }
  if (!addresses || addresses.length === 0) return { ok: false, reason: "dns lookup returned no addresses" };
  for (const addr of addresses) {
    const res = classifyAddress(addr, opts);
    if (!res.ok) {
      return { ok: false, reason: `resolved address blocked (${addr}): ${res.reason || "blocked address"}` };
    }
  }
  return { ok: true, addresses };
}

/**
 * Full check: syntax + DNS resolution + per-address validation of EVERY
 * resolved record (defeats a hostname whose DNS answer points at private or
 * metadata space). Async, matching the original API. For the actual network
 * connection use the pinned outbound transport (safeFetch/outboundFetch),
 * which additionally pins the validated address — a bare check followed by
 * global fetch() re-resolves DNS and is NOT safe against rebinding.
 */
export async function checkUpstreamUrl(
  rawUrl: string,
  opts: SsrfCheckOptions = {}
): Promise<{ ok: boolean; reason?: string; normalizedUrl?: string; addresses?: string[] }> {
  const syntax = checkUpstreamUrlSyntax(rawUrl, opts);
  if (!syntax.ok) return syntax;

  const u = new URL(String(rawUrl).trim());
  let hostname = u.hostname;
  if (hostname.startsWith("[") && hostname.endsWith("]")) hostname = hostname.slice(1, -1);

  const resolved = await resolveAndValidateHost(hostname, opts);
  if (resolved.ok === false) return { ok: false, reason: resolved.reason };
  return { ok: true, normalizedUrl: u.toString(), addresses: resolved.addresses };
}

/** Legacy helpers (pre-Phase-4 names): "not a publicly routable address". */
export function isPrivateIPv4(ip: string): boolean {
  return !classifyAddress(ip, { allowPrivate: false }).ok;
}

export function isPrivateAddress(ip: string): boolean {
  return !classifyAddress(ip, { allowPrivate: false }).ok;
}
