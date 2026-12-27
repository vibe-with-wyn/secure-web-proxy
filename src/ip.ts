/**
 * Numeric IPv4 & IPv6 parser and RFC 6890 / IANA Special-Purpose Address classifier.
 * Avoids string-prefix checks that are easily bypassed via non-canonical IPv6 or
 * IPv4-mapped IPv6 encodings.
 */

export interface IpClassification {
  version: 0 | 4 | 6;
  blocked: boolean;
  reason?: string;
}

interface CidrV4 {
  network: number;
  mask: number;
  reason: string;
}

interface CidrV6 {
  network: bigint;
  mask: bigint;
  reason: string;
}

function makeMaskV4(prefix: number): number {
  if (prefix === 0) return 0;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

function cidrV4(base: string, prefix: number, reason: string): CidrV4 {
  const parsed = parseIPv4(base);
  if (parsed === null) throw new Error(`Invalid CIDR base IPv4: ${base}`);
  const mask = makeMaskV4(prefix);
  return { network: (parsed & mask) >>> 0, mask, reason };
}

function makeMaskV6(prefix: number): bigint {
  if (prefix === 0) return 0n;
  const full = (1n << 128n) - 1n;
  return (full << BigInt(128 - prefix)) & full;
}

function cidrV6(base: string, prefix: number, reason: string): CidrV6 {
  const parsed = parseIPv6(base);
  if (parsed === null) throw new Error(`Invalid CIDR base IPv6: ${base}`);
  const mask = makeMaskV6(prefix);
  return { network: parsed & mask, mask, reason };
}

/**
 * Strict canonical dotted-decimal IPv4 parser.
 * Rejects leading zeros (octal ambiguity), hex, decimal dwords, and shorthand forms.
 */
export function parseIPv4(input: string): number | null {
  const parts = input.split('.');
  if (parts.length !== 4) return null;

  let value = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

export function formatIPv4(value: number): string {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ].join('.');
}

/**
 * Detects non-canonical IPv4 encodings that OS resolvers (`inet_aton` / `getaddrinfo`)
 * often accept to bypass naive SSRF filters:
 *   - Decimal dword: 2130706433
 *   - Hex: 0x7f000001, 0x7f.0.0.1
 *   - Octal: 0177.0.0.1
 *   - Shorthand 2- or 3-part numeric: 127.1, 127.0.1
 */
export function looksLikeAlternativeIPv4(host: string): boolean {
  if (!host || parseIPv4(host) !== null) return false;
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return false;
  return parts.every((p) => /^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(p));
}

/**
 * Strict RFC 4291 IPv6 parser returning a 128-bit BigInt.
 * Handles compressed (`::`), expanded, and embedded dotted-decimal IPv4 (`::ffff:127.0.0.1`).
 * Rejects zone identifiers (`%eth0`) and malformed forms.
 */
export function parseIPv6(input: string): bigint | null {
  if (!input || input.includes('%')) return null;

  let addr = input.toLowerCase();

  // Handle optional embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
  if (addr.includes('.')) {
    const lastColon = addr.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4Part = addr.slice(lastColon + 1);
    const embeddedV4 = parseIPv4(v4Part);
    if (embeddedV4 === null) return null;
    const hi = ((embeddedV4 >>> 16) & 0xffff).toString(16);
    const lo = (embeddedV4 & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (segment === '') return [];
    const pieces = segment.split(':');
    const nums: number[] = [];
    for (const p of pieces) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
      nums.push(parseInt(p, 16));
    }
    return nums;
  };

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]);
    const right = parseGroups(doubleColonParts[1]);
    if (left === null || right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseGroups(addr);
    if (all === null || all.length !== 8) return null;
    groups = all;
  }

  let result = 0n;
  for (const g of groups) {
    result = (result << 16n) | BigInt(g);
  }
  return result;
}

// Complete RFC 6890 / IANA IPv4 non-globally-reachable & special-purpose blocks
const BLOCKED_V4: readonly CidrV4[] = [
  cidrV4('0.0.0.0', 8, 'this_network'),            // RFC 1122
  cidrV4('10.0.0.0', 8, 'rfc1918_private'),        // RFC 1918
  cidrV4('100.64.0.0', 10, 'cgnat_shared'),        // RFC 6598 (incl. Alibaba IMDS 100.100.100.200)
  cidrV4('127.0.0.0', 8, 'loopback'),              // RFC 1122
  cidrV4('169.254.0.0', 16, 'link_local_imds'),    // RFC 3927 (AWS/GCP/Azure IMDS 169.254.169.254)
  cidrV4('172.16.0.0', 12, 'rfc1918_private'),     // RFC 1918
  cidrV4('192.0.0.0', 24, 'ietf_protocol'),        // RFC 6890
  cidrV4('192.0.2.0', 24, 'documentation'),        // RFC 5737 TEST-NET-1
  cidrV4('192.88.99.0', 24, '6to4_relay_anycast'), // RFC 7526 deprecated
  cidrV4('192.168.0.0', 16, 'rfc1918_private'),    // RFC 1918
  cidrV4('198.18.0.0', 15, 'benchmarking'),        // RFC 2544
  cidrV4('198.51.100.0', 24, 'documentation'),     // RFC 5737 TEST-NET-2
  cidrV4('203.0.113.0', 24, 'documentation'),      // RFC 5737 TEST-NET-3
  cidrV4('224.0.0.0', 4, 'multicast'),             // RFC 5771
  cidrV4('240.0.0.0', 4, 'reserved_broadcast'),    // RFC 1112 + 255.255.255.255/32
];

// Prefix for ::ffff:0:0/96 (IPv4-mapped IPv6)
const V4_MAPPED_PREFIX = 0x0000_0000_0000_0000_0000_ffff_0000_0000n;
const V4_MAPPED_MASK = makeMaskV6(96);

// Complete RFC 6890 / IANA IPv6 non-globally-reachable & tunnel-embedding blocks
const BLOCKED_V6: readonly CidrV6[] = [
  cidrV6('::', 96, 'ipv4_compatible_or_loopback'), // ::/128, ::1/128, deprecated IPv4-compat
  cidrV6('::ffff:0:0:0', 96, 'ipv4_translated'),   // RFC 2765
  cidrV6('64:ff9b::', 96, 'nat64_well_known'),     // RFC 6052 (embeds IPv4 in low 32 bits)
  cidrV6('64:ff9b:1::', 48, 'nat64_local'),        // RFC 8215
  cidrV6('100::', 64, 'discard_only'),             // RFC 6666
  cidrV6('2001::', 23, 'ietf_protocol_teredo'),    // RFC 6890 (incl. Teredo 2001::/32 & 2001:2::/48)
  cidrV6('2001:db8::', 32, 'documentation'),       // RFC 3849
  cidrV6('2002::', 16, '6to4_embedded_ipv4'),      // RFC 3056 (embeds IPv4 in bits 16..47)
  cidrV6('fc00::', 7, 'ula_private'),              // RFC 4193 (incl. AWS IPv6 IMDS fd00:ec2::254)
  cidrV6('fe80::', 10, 'link_local'),              // RFC 4291
  cidrV6('fec0::', 10, 'site_local_deprecated'),   // RFC 3879
  cidrV6('ff00::', 8, 'multicast'),                // RFC 4291
];

function classifyV4Numeric(ipNum: number): string | undefined {
  for (const block of BLOCKED_V4) {
    if (((ipNum & block.mask) >>> 0) === block.network) {
      return block.reason;
    }
  }
  return undefined;
}

export function classifyIp(ip: string, blockPrivate = true): IpClassification {
  const v4 = parseIPv4(ip);
  if (v4 !== null) {
    if (!blockPrivate) return { version: 4, blocked: false };
    const reason = classifyV4Numeric(v4);
    return reason ? { version: 4, blocked: true, reason } : { version: 4, blocked: false };
  }

  const v6 = parseIPv6(ip);
  if (v6 !== null) {
    if (!blockPrivate) return { version: 6, blocked: false };

    // Unwrap ::ffff:0:0/96 (IPv4-mapped IPv6) and apply IPv4 RFC 6890 rules
    if ((v6 & V4_MAPPED_MASK) === V4_MAPPED_PREFIX) {
      const innerV4 = Number(v6 & 0xffff_ffffn) >>> 0;
      const reason = classifyV4Numeric(innerV4);
      if (reason) {
        return { version: 6, blocked: true, reason: `ipv4_mapped:${reason}` };
      }
      return { version: 6, blocked: false };
    }

    for (const block of BLOCKED_V6) {
      if ((v6 & block.mask) === block.network) {
        return { version: 6, blocked: true, reason: block.reason };
      }
    }
    return { version: 6, blocked: false };
  }

  return { version: 0, blocked: true, reason: 'invalid_ip' };
}

export function isIpLiteral(host: string): 0 | 4 | 6 {
  if (parseIPv4(host) !== null) return 4;
  if (parseIPv6(host) !== null) return 6;
  return 0;
}

/**
 * Normalizes a socket remoteAddress (which Node may report as "::ffff:127.0.0.1" on dual-stack).
 */
export function normalizeClientIp(raw: string | undefined): string {
  if (!raw) return 'unknown';
  const v6 = parseIPv6(raw);
  if (v6 !== null && (v6 & V4_MAPPED_MASK) === V4_MAPPED_PREFIX) {
    return formatIPv4(Number(v6 & 0xffff_ffffn) >>> 0);
  }
  return raw;
}
