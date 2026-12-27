import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { DohFormat } from './config';
import { isIpLiteral } from './ip';

export interface DnsRecord {
  ip: string;
  ttl: number;
  family: 4 | 6;
}

export interface DnsResolveResult {
  ips: string[];
  source: 'literal' | 'cache' | 'doh' | 'system';
}

export interface DnsResolverOptions {
  dohEnabled: boolean;
  dohUrl: string;
  dohFormat: DohFormat;
  dohTimeoutMs: number;
  cacheTtlMs: number;
  cacheMinTtlMs: number;
  cacheMaxEntries: number;
  now?: () => number;
  systemLookup?: (host: string) => Promise<Array<{ address: string; family: number }>>;
}

interface CacheEntry {
  ips: string[];
  expiresAt: number;
}

const MAX_DOH_RESPONSE_BYTES = 64 * 1024;
const QTYPE_A = 1;
const QTYPE_AAAA = 28;
const QCLASS_IN = 1;

/**
 * Encodes an RFC 1035 DNS query message with transaction ID 0
 * (recommended by RFC 8484 §4.1 to maximize HTTP cacheability).
 */
export function encodeDnsQuery(domain: string, qtype: 1 | 28): Buffer {
  const clean = domain.replace(/\.$/, '').toLowerCase();
  const labels = clean.split('.').filter(Boolean);
  if (labels.length === 0) throw new Error(`Cannot encode empty domain: "${domain}"`);

  let qnameLen = 1; // trailing 0x00 root label
  for (const label of labels) {
    const byteLen = Buffer.byteLength(label, 'ascii');
    if (byteLen === 0 || byteLen > 63) {
      throw new Error(`Invalid DNS label length for "${label}"`);
    }
    qnameLen += 1 + byteLen;
  }

  const buf = Buffer.alloc(12 + qnameLen + 4);
  // Header: ID=0, Flags=0x0100 (RD=1), QDCOUNT=1
  buf.writeUInt16BE(0, 0);
  buf.writeUInt16BE(0x0100, 2);
  buf.writeUInt16BE(1, 4);
  buf.writeUInt16BE(0, 6);
  buf.writeUInt16BE(0, 8);
  buf.writeUInt16BE(0, 10);

  let offset = 12;
  for (const label of labels) {
    const labelBuf = Buffer.from(label, 'ascii');
    buf[offset++] = labelBuf.length;
    labelBuf.copy(buf, offset);
    offset += labelBuf.length;
  }
  buf[offset++] = 0;

  buf.writeUInt16BE(qtype, offset);
  buf.writeUInt16BE(QCLASS_IN, offset + 2);
  return buf;
}

function skipDnsName(buf: Buffer, startOffset: number): number {
  let offset = startOffset;
  let visited = 0;

  while (offset < buf.length) {
    if (++visited > 128) throw new Error('Malformed DNS name (too many labels)');
    const len = buf[offset];
    if (len === 0) {
      return offset + 1;
    }
    if ((len & 0xc0) === 0xc0) {
      // RFC 1035 compression pointer consumes 2 bytes and ends the current name
      if (offset + 2 > buf.length) throw new Error('Truncated DNS compression pointer');
      return offset + 2;
    }
    if ((len & 0xc0) !== 0) {
      throw new Error(`Invalid DNS label prefix byte: 0x${len.toString(16)}`);
    }
    offset += 1 + len;
  }
  throw new Error('Truncated DNS name');
}

export function formatIPv6Bytes(buf: Buffer, offset: number): string {
  const groups: number[] = [];
  for (let i = 0; i < 8; i++) {
    groups.push(buf.readUInt16BE(offset + i * 2));
  }

  // RFC 5952 canonical zero compression (longest run of >= 2 zero groups)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }

  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${left}::${right}`;
}

/**
 * Decodes an RFC 1035 binary DNS response, returning A and AAAA answer records with TTLs.
 */
export function decodeDnsResponse(buf: Buffer): { rcode: number; records: DnsRecord[] } {
  if (buf.length < 12) throw new Error('DNS response shorter than 12-byte header');

  const rcode = buf[3] & 0x0f;
  const qdCount = buf.readUInt16BE(4);
  const anCount = buf.readUInt16BE(6);

  let offset = 12;
  for (let i = 0; i < qdCount; i++) {
    offset = skipDnsName(buf, offset);
    if (offset + 4 > buf.length) throw new Error('Truncated DNS question');
    offset += 4;
  }

  const records: DnsRecord[] = [];
  for (let i = 0; i < anCount; i++) {
    offset = skipDnsName(buf, offset);
    if (offset + 10 > buf.length) throw new Error('Truncated DNS answer header');

    const type = buf.readUInt16BE(offset);
    const cls = buf.readUInt16BE(offset + 2);
    const ttl = buf.readUInt32BE(offset + 4);
    const rdlen = buf.readUInt16BE(offset + 8);
    offset += 10;

    if (offset + rdlen > buf.length) throw new Error('Truncated DNS answer RDATA');

    if (cls === QCLASS_IN) {
      if (type === QTYPE_A && rdlen === 4) {
        const ip = `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
        records.push({ ip, ttl, family: 4 });
      } else if (type === QTYPE_AAAA && rdlen === 16) {
        const ip = formatIPv6Bytes(buf, offset);
        records.push({ ip, ttl, family: 6 });
      }
    }
    offset += rdlen;
  }

  return { rcode, records };
}

function httpRequestBuffer(
  url: URL,
  options: {
    method: 'GET' | 'POST';
    headers: Record<string, string>;
    body?: Buffer;
    timeoutMs: number;
  }
): Promise<{ statusCode: number; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === 'https:' ? https : http;
    const req = transport.request(
      url,
      {
        method: options.method,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_DOH_RESPONSE_BYTES) {
            req.destroy(new Error('doh_response_too_large'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks),
          });
        });
        res.on('error', reject);
      }
    );

    req.setTimeout(options.timeoutMs, () => {
      req.destroy(new Error('doh_timeout'));
    });
    req.on('error', reject);

    if (options.body) req.write(options.body);
    req.end();
  });
}

function orderIpsPreferV4(records: DnsRecord[]): string[] {
  const seen = new Set<string>();
  const v4: string[] = [];
  const v6: string[] = [];

  for (const r of records) {
    if (seen.has(r.ip)) continue;
    seen.add(r.ip);
    if (r.family === 4) v4.push(r.ip);
    else v6.push(r.ip);
  }
  return [...v4, ...v6];
}

export class DnsResolver {
  private readonly cache = new Map<string, CacheEntry>();
  private readonly now: () => number;
  private readonly systemLookup: (
    host: string
  ) => Promise<Array<{ address: string; family: number }>>;

  constructor(private readonly opts: DnsResolverOptions) {
    this.now = opts.now ?? (() => Date.now());
    this.systemLookup =
      opts.systemLookup ??
      ((host: string) => dns.promises.lookup(host, { all: true }));
  }

  async resolve(host: string): Promise<DnsResolveResult> {
    if (isIpLiteral(host) !== 0) {
      return { ips: [host], source: 'literal' };
    }

    const key = host.toLowerCase();
    const nowMs = this.now();

    // Check bounded LRU cache
    if (this.opts.cacheTtlMs > 0) {
      const cached = this.cache.get(key);
      if (cached) {
        if (cached.expiresAt > nowMs && cached.ips.length > 0) {
          // Promote to MRU
          this.cache.delete(key);
          this.cache.set(key, cached);
          return { ips: [...cached.ips], source: 'cache' };
        }
        this.cache.delete(key);
      }
    }

    if (!this.opts.dohEnabled) {
      const addrs = await this.systemLookup(key);
      const records: DnsRecord[] = [];
      for (const a of addrs) {
        const fam = isIpLiteral(a.address);
        if (fam === 4 || fam === 6) {
          records.push({
            ip: a.address,
            ttl: Math.floor(this.opts.cacheTtlMs / 1000),
            family: fam,
          });
        }
      }
      const ips = orderIpsPreferV4(records);
      if (ips.length > 0) {
        this.putCache(key, ips, this.opts.cacheTtlMs);
      }
      return { ips, source: 'system' };
    }

    // Query A and AAAA concurrently
    const [aRes, aaaaRes] = await Promise.allSettled([
      this.queryDoh(key, 'A'),
      this.queryDoh(key, 'AAAA'),
    ]);

    const records: DnsRecord[] = [];
    if (aRes.status === 'fulfilled') records.push(...aRes.value);
    if (aaaaRes.status === 'fulfilled') records.push(...aaaaRes.value);

    // If both failed with errors, propagate so caller knows DNS errored
    if (aRes.status === 'rejected' && aaaaRes.status === 'rejected') {
      throw aRes.reason;
    }

    const ips = orderIpsPreferV4(records);
    if (ips.length > 0) {
      const minRecordTtlMs = records.reduce(
        (min, r) => Math.min(min, r.ttl * 1000),
        this.opts.cacheTtlMs
      );
      const effectiveTtlMs = Math.max(
        this.opts.cacheMinTtlMs,
        Math.min(this.opts.cacheTtlMs, minRecordTtlMs)
      );
      this.putCache(key, ips, effectiveTtlMs);
    }

    return { ips, source: 'doh' };
  }

  private async queryDoh(name: string, type: 'A' | 'AAAA'): Promise<DnsRecord[]> {
    const baseUrl = new URL(this.opts.dohUrl);

    if (this.opts.dohFormat === 'wire') {
      const qtype = type === 'A' ? QTYPE_A : QTYPE_AAAA;
      const packet = encodeDnsQuery(name, qtype);
      const res = await httpRequestBuffer(baseUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/dns-message',
          accept: 'application/dns-message',
          'content-length': String(packet.length),
        },
        body: packet,
        timeoutMs: this.opts.dohTimeoutMs,
      });

      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw new Error(`doh_http_${res.statusCode}`);
      }
      const decoded = decodeDnsResponse(res.body);
      if (decoded.rcode !== 0) {
        return [];
      }
      return decoded.records;
    }

    // Legacy Cloudflare / Google JSON API fallback
    baseUrl.searchParams.set('name', name);
    baseUrl.searchParams.set('type', type);
    const res = await httpRequestBuffer(baseUrl, {
      method: 'GET',
      headers: { accept: 'application/dns-json' },
      timeoutMs: this.opts.dohTimeoutMs,
    });

    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new Error(`doh_http_${res.statusCode}`);
    }

    const json = JSON.parse(res.body.toString('utf8')) as {
      Status?: number;
      Answer?: Array<{ data?: unknown; TTL?: unknown }>;
    };
    if (typeof json.Status === 'number' && json.Status !== 0) {
      return [];
    }

    const answers = Array.isArray(json.Answer) ? json.Answer : [];
    const records: DnsRecord[] = [];
    for (const ans of answers) {
      if (typeof ans?.data !== 'string') continue;
      const fam = isIpLiteral(ans.data);
      if (fam === 4 || fam === 6) {
        const ttl =
          typeof ans.TTL === 'number' && Number.isFinite(ans.TTL) && ans.TTL >= 0
            ? ans.TTL
            : Math.floor(this.opts.cacheTtlMs / 1000);
        records.push({ ip: ans.data, ttl, family: fam });
      }
    }
    return records;
  }

  private putCache(key: string, ips: string[], ttlMs: number): void {
    if (ttlMs <= 0 || this.opts.cacheMaxEntries <= 0) return;

    if (this.cache.has(key)) {
      this.cache.delete(key);
    } else if (this.cache.size >= this.opts.cacheMaxEntries) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) this.cache.delete(oldestKey);
    }
    this.cache.set(key, { ips: [...ips], expiresAt: this.now() + ttlMs });
  }

  getCacheSize(): number {
    return this.cache.size;
  }

  clearCache(): void {
    this.cache.clear();
  }
}
