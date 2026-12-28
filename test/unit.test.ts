import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { createAuthenticator } from '../src/auth';
import { loadConfig } from '../src/config';
import { decodeDnsResponse, DnsResolver, encodeDnsQuery } from '../src/dns';
import { classifyIp, looksLikeAlternativeIPv4, parseIPv4, parseIPv6 } from '../src/ip';
import {
  evaluateDestinationPolicy,
  matchesDomainRule,
  parseConnectAuthority,
} from '../src/policy';
import { RateLimiter } from '../src/ratelimit';
import { parseClientHello } from '../src/sni';
import { buildClientHelloRecord } from './helpers';

describe('RFC 6890 IP parser and SSRF classifier', () => {
  it('blocks private, loopback, IMDS, CGNAT, and reserved IPv4 ranges', () => {
    const blocked = [
      '0.0.0.0',
      '0.1.2.3',
      '10.0.0.1',
      '100.64.0.1',
      '100.100.100.200', // Alibaba IMDS inside CGNAT
      '127.0.0.1',
      '127.255.255.254',
      '169.254.169.254', // AWS/GCP/Azure IMDS
      '172.16.0.1',
      '172.31.255.255',
      '192.0.0.1',
      '192.0.2.1',
      '192.88.99.1',
      '192.168.1.1',
      '198.18.0.1',
      '198.51.100.1',
      '203.0.113.1',
      '224.0.0.1',
      '240.0.0.1',
      '255.255.255.255',
    ];
    for (const ip of blocked) {
      const res = classifyIp(ip, true);
      assert.equal(res.blocked, true, `expected ${ip} to be blocked`);
    }
  });

  it('allows globally routable IPv4 and IPv6 addresses', () => {
    const allowed = [
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '172.32.0.1',
      '2606:4700:4700::1111',
      '2606:2800:220:1:248:1893:25c8:1946',
      '::ffff:1.1.1.1',
    ];
    for (const ip of allowed) {
      const res = classifyIp(ip, true);
      assert.equal(res.blocked, false, `expected ${ip} to be allowed, got ${res.reason}`);
    }
  });

  it('blocks IPv6 SSRF bypasses: mapped IPv4, expanded loopback, NAT64, 6to4, ULA IMDS, zone IDs', () => {
    const bypasses = [
      '::',
      '::1',
      '0:0:0:0:0:0:0:1',
      '0000:0000:0000:0000:0000:0000:0000:0001',
      '0000::0001',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:169.254.169.254',
      '::ffff:10.0.0.1',
      '::ffff:192.168.1.1',
      '::127.0.0.1',
      '64:ff9b::127.0.0.1',
      '64:ff9b:1::1',
      '2002:7f00:0001::',
      '2001::1',
      '2001:db8::1',
      'fc00::1',
      'fd00:ec2::254', // AWS IPv6 IMDS
      'fe80::1',
      'fe80::1%eth0', // zone identifier
      'ff02::1',
    ];
    for (const ip of bypasses) {
      const res = classifyIp(ip, true);
      assert.equal(res.blocked, true, `expected IPv6 bypass ${ip} to be blocked`);
    }
  });

  it('rejects non-canonical IPv4 encodings', () => {
    for (const tricky of ['2130706433', '0x7f000001', '0177.0.0.1', '127.1', '127.0.1', '0x7f.0.0.1']) {
      assert.equal(parseIPv4(tricky), null);
      assert.equal(looksLikeAlternativeIPv4(tricky), true, `expected ${tricky} detected`);
    }
    assert.equal(parseIPv6('fe80::1%eth0'), null);
  });
});

describe('RFC 9110 authority parser and destination ACLs', () => {
  it('parses valid authorities and normalizes trailing dots and case', () => {
    assert.deepEqual(parseConnectAuthority('API.Example.COM.:443'), {
      host: 'api.example.com',
      port: 443,
      isIpLiteral: false,
    });
    assert.deepEqual(parseConnectAuthority('[2606:4700:4700::1111]:443'), {
      host: '2606:4700:4700::1111',
      port: 443,
      isIpLiteral: true,
    });
    assert.deepEqual(parseConnectAuthority('1.1.1.1:8443'), {
      host: '1.1.1.1',
      port: 8443,
      isIpLiteral: true,
    });
  });

  it('rejects malformed, smuggled, and obfuscated authorities', () => {
    const bad = [
      '',
      'example.com', // missing port in strict mode
      'example.com:0',
      'example.com:65536',
      'example.com:abc',
      '[::1]:99999', // out-of-range IPv6 port
      '[::1]:0',
      'foo:bar:443',
      'trusted.com@127.0.0.1:443',
      'example.com:443/path',
      'example.com\\@127.0.0.1:443',
      '2130706433:443',
      '0x7f000001:443',
      '0177.0.0.1:443',
      '127.1:443',
      'example.com..:443',
    ];
    for (const raw of bad) {
      assert.equal(parseConnectAuthority(raw, true), null, `expected "${raw}" to be rejected`);
    }
  });

  it('enforces port allowlist, trailing-dot normalization, and safe wildcards', () => {
    assert.equal(matchesDomainRule('sub.example.com', '*.example.com'), true);
    assert.equal(matchesDomainRule('a.b.example.com.', '*.example.com'), true);
    assert.equal(matchesDomainRule('example.com', '*.example.com'), false);
    assert.equal(matchesDomainRule('notexample.com', '*.example.com'), false);

    const cfg = {
      allowedPorts: new Set([443]),
      allowDomains: ['*.trusted.com', 'exact.org'],
      denyDomains: ['secret.trusted.com'],
    };

    assert.equal(
      evaluateDestinationPolicy({ host: 'api.trusted.com', port: 443, isIpLiteral: false }, cfg).allowed,
      true
    );
    assert.equal(
      evaluateDestinationPolicy({ host: 'api.trusted.com', port: 22, isIpLiteral: false }, cfg).allowed,
      false
    );
    assert.equal(
      evaluateDestinationPolicy({ host: 'secret.trusted.com', port: 443, isIpLiteral: false }, cfg).allowed,
      false
    );
    assert.equal(
      evaluateDestinationPolicy({ host: 'random.net', port: 443, isIpLiteral: false }, cfg).allowed,
      false
    );
  });
});

describe('Timing-safe Basic auth', () => {
  it('validates credentials and rejects malformed headers', () => {
    const auth = createAuthenticator({ user: 'alice', pass: 's3cr3t:with:colons' });
    const makeReq = (hdr?: string) =>
      ({ headers: hdr ? { 'proxy-authorization': hdr } : {} }) as unknown as http.IncomingMessage;

    const good = `Basic ${Buffer.from('alice:s3cr3t:with:colons').toString('base64')}`;
    const goodTab = `Basic\t${Buffer.from('alice:s3cr3t:with:colons').toString('base64')}`;
    const badPass = `Basic ${Buffer.from('alice:wrong').toString('base64')}`;
    const badUser = `Basic ${Buffer.from('bob:s3cr3t:with:colons').toString('base64')}`;
    const hugeHeader = `Basic ${'A'.repeat(5000)}`;

    assert.equal(auth.verify(makeReq(good)), true);
    assert.equal(auth.verify(makeReq(goodTab)), true);
    assert.equal(auth.verify(makeReq(badPass)), false);
    assert.equal(auth.verify(makeReq(badUser)), false);
    assert.equal(auth.verify(makeReq(hugeHeader)), false);
    assert.equal(auth.verify(makeReq('Bearer token')), false);
    assert.equal(auth.verify(makeReq()), false);
  });
});

describe('RateLimiter concurrency, token bucket, and idempotent release', () => {
  it('guards against double-decrement when release() is called multiple times', () => {
    const rl = new RateLimiter({
      maxGlobalConns: 10,
      maxConnsPerClient: 5,
      maxConnsPerIp: 5,
      rateLimitPerMin: 0,
      rateLimitBurst: 10,
    });

    const l1 = rl.tryAcquire('10.0.0.1', '1.1.1.1');
    const l2 = rl.tryAcquire('10.0.0.1', '1.1.1.1');
    assert.equal(l1.allowed, true);
    assert.equal(l2.allowed, true);
    assert.equal(rl.getStats().activeGlobal, 2);

    // Call release 5 times on l1 — must decrement only once!
    if (l1.allowed) {
      for (let i = 0; i < 5; i++) l1.release();
    }
    assert.equal(rl.getStats().activeGlobal, 1);

    if (l2.allowed) l2.release();
    assert.equal(rl.getStats().activeGlobal, 0);
  });

  it('enforces token bucket burst and recovers as time advances', () => {
    let clock = 1_000_000;
    const rl = new RateLimiter({
      maxGlobalConns: 100,
      maxConnsPerClient: 100,
      maxConnsPerIp: 100,
      rateLimitPerMin: 60, // 1 token/sec
      rateLimitBurst: 2,
      now: () => clock,
    });

    const r1 = rl.tryAcquire('clientA', '1.1.1.1');
    const r2 = rl.tryAcquire('clientA', '1.1.1.1');
    const r3 = rl.tryAcquire('clientA', '1.1.1.1');
    assert.equal(r1.allowed, true);
    assert.equal(r2.allowed, true);
    assert.equal(r3.allowed, false);
    if (!r3.allowed) {
      assert.equal(r3.status, 429);
      assert.ok((r3.retryAfterSec ?? 0) >= 1);
    }

    clock += 1_500; // +1.5 tokens
    const r4 = rl.tryAcquire('clientA', '1.1.1.1');
    assert.equal(r4.allowed, true);
  });
});

describe('RFC 1035/8484 DNS wire format and LRU cache', () => {
  it('encodes queries with ID=0 and decodes compressed A + AAAA answers with TTL', () => {
    const q = encodeDnsQuery('example.com', 1);
    assert.equal(q.readUInt16BE(0), 0); // RFC 8484 recommends ID 0
    assert.equal(q.readUInt16BE(2), 0x0100); // RD=1
    assert.equal(q.readUInt16BE(4), 1); // QDCOUNT=1

    // Build synthetic RFC 1035 response echoing question + 1 A record + 1 AAAA record via 0xc00c pointer
    const header = Buffer.from([
      0x00, 0x00, // ID
      0x81, 0x80, // QR=1, RD=1, RA=1, RCODE=0
      0x00, 0x01, // QDCOUNT=1
      0x00, 0x02, // ANCOUNT=2
      0x00, 0x00,
      0x00, 0x00,
    ]);
    const question = q.subarray(12);
    const ansA = Buffer.from([
      0xc0, 0x0c, // compression pointer to offset 12
      0x00, 0x01, // TYPE A
      0x00, 0x01, // CLASS IN
      0x00, 0x00, 0x00, 0x2a, // TTL 42s
      0x00, 0x04, // RDLENGTH 4
      93, 184, 216, 34,
    ]);
    const ansAAAA = Buffer.from([
      0xc0, 0x0c,
      0x00, 0x1c, // TYPE AAAA
      0x00, 0x01, // CLASS IN
      0x00, 0x00, 0x00, 0x78, // TTL 120s
      0x00, 0x10, // RDLENGTH 16
      0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11,
    ]);

    const decoded = decodeDnsResponse(Buffer.concat([header, question, ansA, ansAAAA]));
    assert.equal(decoded.rcode, 0);
    assert.deepEqual(decoded.records, [
      { ip: '93.184.216.34', ttl: 42, family: 4 },
      { ip: '2606:4700:4700::1111', ttl: 120, family: 6 },
    ]);
  });

  it('evicts oldest entries in LRU cache when maxEntries is reached', async () => {
    let nowMs = 10_000;
    let calls = 0;
    const resolver = new DnsResolver({
      dohEnabled: false,
      dohUrl: 'https://cloudflare-dns.com/dns-query',
      dohFormat: 'wire',
      dohTimeoutMs: 1000,
      cacheTtlMs: 30_000,
      cacheMinTtlMs: 1_000,
      cacheMaxEntries: 2,
      now: () => nowMs,
      systemLookup: async () => {
        calls += 1;
        return [{ address: '1.1.1.1', family: 4 }];
      },
    });

    await resolver.resolve('a.example');
    await resolver.resolve('b.example');
    assert.equal(resolver.getCacheSize(), 2);

    // Touch a.example so b.example becomes LRU
    const hit = await resolver.resolve('a.example');
    assert.equal(hit.source, 'cache');
    assert.equal(calls, 2);

    // Insert c.example -> evicts b.example
    await resolver.resolve('c.example');
    assert.equal(resolver.getCacheSize(), 2);
    assert.equal((await resolver.resolve('a.example')).source, 'cache');
    assert.equal((await resolver.resolve('b.example')).source, 'system');

    // Expire cache
    nowMs += 40_000;
    assert.equal((await resolver.resolve('c.example')).source, 'system');
  });
});

describe('TLS ClientHello SNI & ECH parser', () => {
  it('extracts SNI and handles TCP fragmentation of large PQ-sized ClientHello', () => {
    const rec = buildClientHelloRecord({ sni: 'API.Example.COM.', paddingBytes: 2200 });
    assert.ok(rec.length > 2200);

    // Simulate 3 TCP chunks
    const c1 = rec.subarray(0, 3);
    const c2 = rec.subarray(0, 1400);
    assert.deepEqual(parseClientHello(c1), { status: 'need_more' });
    assert.deepEqual(parseClientHello(c2), { status: 'need_more' });
    assert.deepEqual(parseClientHello(rec), {
      status: 'ok',
      sni: 'api.example.com',
      hasEch: false,
    });
  });

  it('detects structurally valid RFC 9849 ECH (0xfe0d) and rejects forged/dummy 0xfe0d', () => {
    const validEch = buildClientHelloRecord({ sni: 'cloudflare-ech.com', includeEch: true });
    assert.deepEqual(parseClientHello(validEch), {
      status: 'ok',
      sni: 'cloudflare-ech.com',
      hasEch: true,
    });

    const forgedEch = buildClientHelloRecord({ sni: 'evil.test', includeMalformedEch: true });
    assert.deepEqual(parseClientHello(forgedEch), {
      status: 'ok',
      sni: 'evil.test',
      hasEch: false,
    });
  });

  it('returns not_tls cleanly on plaintext protocols without throwing', () => {
    assert.deepEqual(parseClientHello(Buffer.from('GET / HTTP/1.1\r\n\r\n')), { status: 'not_tls' });
    assert.deepEqual(parseClientHello(Buffer.from('SSH-2.0-OpenSSH_9.0\r\n')), { status: 'not_tls' });
  });
});

describe('Config validation', () => {
  it('fails fast on misconfigured env vars', () => {
    assert.throws(() => loadConfig({ PROXY_TLS_KEY: './only-key.pem' }), /PROXY_TLS_CERT/);
    assert.throws(() => loadConfig({ PROXY_USER: 'only-user' }), /PROXY_PASS/);
    assert.throws(() => loadConfig({ PORT: '99999' }), /PORT/);
    assert.throws(() => loadConfig({ DOH_URL: 'ftp://bad.example' }), /DOH_URL/);
    assert.throws(() => loadConfig({ SNI_MODE: 'bogus' }), /SNI_MODE/);
    assert.throws(() => loadConfig({ ALLOWED_PORTS: 'notaport' }), /ALLOWED_PORTS/);
  });
});
