import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { AddressInfo } from 'node:net';
import { describe, it } from 'node:test';
import { loadConfig } from '../src/config';
import { DnsResolver } from '../src/dns';
import { createProxyServer } from '../src/proxy';
import { buildClientHelloRecord } from './helpers';

/** Builds an RFC 1035 wire response for a received wire query. */
function buildWireDnsResponse(query: Buffer, ips: string[], ttl = 60): Buffer {
  // Parse requested QNAME & QTYPE
  let offset = 12;
  while (offset < query.length && query[offset] !== 0) {
    offset += 1 + query[offset];
  }
  const qEnd = offset + 5; // 0x00 + QTYPE(2) + QCLASS(2)
  const qtype = query.readUInt16BE(offset + 1);
  const question = query.subarray(12, qEnd);

  const answers: Buffer[] = [];
  for (const ip of ips) {
    if (qtype === 1 && net.isIP(ip) === 4) {
      const octets = ip.split('.').map(Number);
      answers.push(
        Buffer.from([
          0xc0, 0x0c,
          0x00, 0x01,
          0x00, 0x01,
          (ttl >>> 24) & 0xff, (ttl >>> 16) & 0xff, (ttl >>> 8) & 0xff, ttl & 0xff,
          0x00, 0x04,
          ...octets,
        ])
      );
    } else if (qtype === 28 && net.isIP(ip) === 6) {
      // Minimal support for ::1 in tests
      const v6Bytes = Buffer.alloc(16);
      if (ip === '::1') v6Bytes[15] = 1;
      answers.push(
        Buffer.concat([
          Buffer.from([
            0xc0, 0x0c,
            0x00, 0x1c,
            0x00, 0x01,
            (ttl >>> 24) & 0xff, (ttl >>> 16) & 0xff, (ttl >>> 8) & 0xff, ttl & 0xff,
            0x00, 0x10,
          ]),
          v6Bytes,
        ])
      );
    }
  }

  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.readUInt16BE(0), 0);
  // QR=1, RD=1, RA=1, RCODE=0 (or 3 NXDOMAIN if ips empty)
  header.writeUInt16BE(ips.length > 0 ? 0x8180 : 0x8183, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT
  header.writeUInt16BE(answers.length, 6); // ANCOUNT

  return Buffer.concat([header, question, ...answers]);
}

function readQueryName(query: Buffer): string {
  const labels: string[] = [];
  let offset = 12;
  while (offset < query.length) {
    const len = query[offset++];
    if (len === 0) break;
    labels.push(query.subarray(offset, offset + len).toString('ascii'));
    offset += len;
  }
  return labels.join('.').toLowerCase();
}

async function startMockDohServer(
  records: Record<string, string[]>
): Promise<{ url: string; getQueryCount: () => number; close: () => Promise<void> }> {
  let queryCount = 0;
  const srv = http.createServer((req, res) => {
    queryCount += 1;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const name = readQueryName(body);
      const ips = records[name] ?? [];
      const resp = buildWireDnsResponse(body, ips);
      res.writeHead(200, { 'content-type': 'application/dns-message' });
      res.end(resp);
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = (srv.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}/dns-query`,
    getQueryCount: () => queryCount,
    close: () => new Promise<void>((resolve) => srv.close(() => resolve())),
  };
}

function httpGet(port: number, path: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    http
      .get({ host: '127.0.0.1', port, path }, (res) => {
        let body = '';
        res.on('data', (d) => (body += d));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
      })
      .on('error', reject);
  });
}

function sendRawConnect(
  proxyPort: number,
  authority: string,
  headers: Record<string, string> = {},
  options: { initialPayload?: Buffer; allowHalfOpen?: boolean } = {}
): Promise<{ statusLine: string; headers: string; socket: net.Socket; leftover: Buffer }> {
  return new Promise((resolve, reject) => {
    const sock = net.connect(
      { host: '127.0.0.1', port: proxyPort, allowHalfOpen: options.allowHalfOpen ?? false },
      () => {
        let req = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
        for (const [k, v] of Object.entries(headers)) {
          req += `${k}: ${v}\r\n`;
        }
        req += '\r\n';
        sock.write(req);
        if (options.initialPayload && options.initialPayload.length > 0) {
          sock.write(options.initialPayload);
        }
      }
    );

    let buf = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const sepIdx = buf.indexOf('\r\n\r\n');
      if (sepIdx !== -1) {
        sock.removeListener('data', onData);
        sock.removeListener('error', onErr);
        const headerText = buf.subarray(0, sepIdx).toString('utf8');
        const leftover = buf.subarray(sepIdx + 4);
        const [statusLine] = headerText.split('\r\n');
        resolve({ statusLine, headers: headerText, socket: sock, leftover });
      }
    };
    const onErr = (err: Error) => reject(err);
    sock.on('data', onData);
    sock.on('error', onErr);
  });
}

describe('Proxy end-to-end integration tests (offline)', () => {
  it('serves /health, /ready, /metrics and rejects plain GET with 405', async () => {
    const config = loadConfig({ PORT: '0', LOG_LEVEL: 'silent' }, { checkTlsFiles: false });
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      assert.deepEqual(await httpGet(port, '/health'), { status: 200, body: 'ok' });
      assert.deepEqual(await httpGet(port, '/ready'), { status: 200, body: 'ready' });
      const metrics = await httpGet(port, '/metrics');
      assert.equal(metrics.status, 200);
      assert.match(metrics.body, /swp_tunnels_active 0/);
      assert.equal((await httpGet(port, '/anything')).status, 405);
    } finally {
      await proxy.stop();
    }
  });

  it('fails closed on NXDOMAIN DoH lookup (regression: never dials localhost via host=null)', async () => {
    let localHits = 0;
    const canary = net.createServer((s) => {
      localHits += 1;
      s.end('PWNED');
    });
    await new Promise<void>((r) => canary.listen(0, '127.0.0.1', r));
    const canaryPort = (canary.address() as AddressInfo).port;

    const doh = await startMockDohServer({}); // returns NXDOMAIN for everything
    const config = loadConfig(
      {
        PORT: '0',
        DOH_ENABLED: '1',
        DOH_URL: doh.url,
        DOH_FORMAT: 'wire',
        ALLOWED_PORTS: '*',
        BLOCK_PRIVATE: '1',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      const res = await sendRawConnect(port, `does-not-exist.invalid:${canaryPort}`);
      res.socket.destroy();
      assert.match(res.statusLine, /^HTTP\/1\.1 502 /);
      assert.equal(localHits, 0, 'canary localhost server must NEVER be reached');
    } finally {
      await proxy.stop();
      await doh.close();
      await new Promise<void>((r) => canary.close(() => r()));
    }
  });

  it('enforces auth (407), RFC 6890 SSRF blocking (403) across DoH and system DNS, and port/domain ACLs', async () => {
    const doh = await startMockDohServer({
      'internal.test': ['127.0.0.1'],
      'dual-ssrf.test': ['93.184.216.34', '169.254.169.254'], // mixed public + IMDS -> reject!
    });

    const config = loadConfig(
      {
        PORT: '0',
        PROXY_USER: 'admin',
        PROXY_PASS: 'hunter2',
        DOH_ENABLED: '1',
        DOH_URL: doh.url,
        DOH_FORMAT: 'wire',
        BLOCK_PRIVATE: '1',
        ALLOWED_PORTS: '443',
        DENY_DOMAINS: 'blocked.test',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();
    const authHdr = { 'Proxy-Authorization': `Basic ${Buffer.from('admin:hunter2').toString('base64')}` };

    try {
      // Missing auth -> 407
      const noAuth = await sendRawConnect(port, 'example.com:443');
      noAuth.socket.destroy();
      assert.match(noAuth.statusLine, /^HTTP\/1\.1 407 /);

      // Disallowed port -> 403
      const badPort = await sendRawConnect(port, 'example.com:22', authHdr);
      badPort.socket.destroy();
      assert.match(badPort.statusLine, /^HTTP\/1\.1 403 /);

      // Trailing-dot domain denylist bypass attempt -> 403
      const deniedDot = await sendRawConnect(port, 'BLOCKED.TEST.:443', authHdr);
      deniedDot.socket.destroy();
      assert.match(deniedDot.statusLine, /^HTTP\/1\.1 403 /);

      // Direct IPv4-mapped IPv6 bypass -> 403
      const v4Mapped = await sendRawConnect(port, '[::ffff:127.0.0.1]:443', authHdr);
      v4Mapped.socket.destroy();
      assert.match(v4Mapped.statusLine, /^HTTP\/1\.1 403 /);

      // Expanded IPv6 loopback -> 403
      const expandedLoop = await sendRawConnect(port, '[0:0:0:0:0:0:0:1]:443', authHdr);
      expandedLoop.socket.destroy();
      assert.match(expandedLoop.statusLine, /^HTTP\/1\.1 403 /);

      // DoH resolved private IP -> 403
      const dohPriv = await sendRawConnect(port, 'internal.test:443', authHdr);
      dohPriv.socket.destroy();
      assert.match(dohPriv.statusLine, /^HTTP\/1\.1 403 /);

      // Mixed public + IMDS record -> strict validate-all rejects -> 403
      const dualSsrf = await sendRawConnect(port, 'dual-ssrf.test:443', authHdr);
      dualSsrf.socket.destroy();
      assert.match(dualSsrf.statusLine, /^HTTP\/1\.1 403 /);
    } finally {
      await proxy.stop();
      await doh.close();
    }

    // Verify DOH_ENABLED=0 (system DNS) still blocks private IPs
    const sysConfig = loadConfig(
      { PORT: '0', DOH_ENABLED: '0', BLOCK_PRIVATE: '1', ALLOWED_PORTS: '443', LOG_LEVEL: 'silent' },
      { checkTlsFiles: false }
    );
    const sysResolver = new DnsResolver({
      dohEnabled: false,
      dohUrl: sysConfig.dohUrl,
      dohFormat: 'wire',
      dohTimeoutMs: 1000,
      cacheTtlMs: 10_000,
      cacheMinTtlMs: 1000,
      cacheMaxEntries: 100,
      systemLookup: async () => [{ address: '169.254.169.254', family: 4 }],
    });
    const sysProxy = createProxyServer(sysConfig, { resolver: sysResolver });
    const { port: sysPort } = await sysProxy.start();
    try {
      const res = await sendRawConnect(sysPort, 'metadata.local:443');
      res.socket.destroy();
      assert.match(res.statusLine, /^HTTP\/1\.1 403 /);
    } finally {
      await sysProxy.stop();
    }
  });

  it('tunnels bidirectionally via RFC 8484 DoH, preserves TCP half-close, and obeys RFC 9110 framing', async () => {
    // Upstream waits for client FIN (half-close), then replies after a short delay
    const upstream = net.createServer({ allowHalfOpen: true }, (sock) => {
      const chunks: Buffer[] = [];
      sock.on('data', (c) => chunks.push(c));
      sock.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        setTimeout(() => {
          sock.end(`ECHO:${body}`);
        }, 25);
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
    const upPort = (upstream.address() as AddressInfo).port;

    const doh = await startMockDohServer({ 'echo.test': ['127.0.0.1'] });
    const config = loadConfig(
      {
        PORT: '0',
        DOH_ENABLED: '1',
        DOH_URL: doh.url,
        DOH_FORMAT: 'wire',
        BLOCK_PRIVATE: '0', // allow localhost mock upstream
        ALLOWED_PORTS: '*',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      const res = await sendRawConnect(port, `echo.test:${upPort}`, {}, { allowHalfOpen: true });
      assert.match(res.statusLine, /^HTTP\/1\.1 200 Connection Established$/);
      // RFC 9110 §9.3.6 MUST NOT send Content-Length or Transfer-Encoding on 2xx CONNECT
      assert.doesNotMatch(res.headers, /content-length/i);
      assert.doesNotMatch(res.headers, /transfer-encoding/i);

      // Send payload and immediately half-close client write side
      const received = await new Promise<string>((resolve, reject) => {
        const parts: Buffer[] = res.leftover.length ? [res.leftover] : [];
        res.socket.on('data', (d) => parts.push(d));
        res.socket.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
        res.socket.on('error', reject);
        res.socket.end('hello-half-close');
      });
      assert.equal(received, 'ECHO:hello-half-close');

      // Second request should hit DNS cache
      const res2 = await sendRawConnect(port, `echo.test:${upPort}`);
      res2.socket.end('second');
      await new Promise<void>((r) => res2.socket.once('close', r));

      // Wait briefly for close events to settle
      await new Promise((r) => setTimeout(r, 30));
      const metrics = (await httpGet(port, '/metrics')).body;
      assert.match(metrics, /swp_tunnels_active 0/);
      assert.match(metrics, /swp_tunnels_total\{outcome="ok"\} 2/);
      assert.match(metrics, /swp_dns_lookups_total\{result="doh_ok"\} 1/);
      assert.match(metrics, /swp_dns_lookups_total\{result="cache_hit"\} 1/);
    } finally {
      await proxy.stop();
      await doh.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it('never injects HTTP 502 into an established tunnel when upstream abruptly resets', async () => {
    const upstream = net.createServer((sock) => {
      sock.write('RAW_TLS_BYTES', () => {
        setTimeout(() => sock.destroy(), 15);
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
    const upPort = (upstream.address() as AddressInfo).port;

    const config = loadConfig(
      { PORT: '0', DOH_ENABLED: '0', BLOCK_PRIVATE: '0', ALLOWED_PORTS: '*', LOG_LEVEL: 'silent' },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      const res = await sendRawConnect(port, `127.0.0.1:${upPort}`);
      assert.match(res.statusLine, /^HTTP\/1\.1 200 /);

      const received = await new Promise<string>((resolve) => {
        const parts: Buffer[] = res.leftover.length ? [res.leftover] : [];
        res.socket.on('data', (d) => parts.push(d));
        res.socket.on('close', () => resolve(Buffer.concat(parts).toString('utf8')));
        res.socket.on('error', () => {});
      });

      assert.equal(received, 'RAW_TLS_BYTES');
      assert.doesNotMatch(received, /HTTP\/1\.1 502/);
    } finally {
      await proxy.stop();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it('enforces passive TLS SNI matching across TCP fragments and respects ECH policy', async () => {
    let upstreamReceivedBytes = 0;
    const upstream = net.createServer((sock) => {
      sock.on('data', (chunk) => {
        upstreamReceivedBytes += chunk.length;
        sock.end(Buffer.from('SERVER_HELLO_OK'));
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
    const upPort = (upstream.address() as AddressInfo).port;

    const doh = await startMockDohServer({ 'allowed.test': ['127.0.0.1'] });
    const config = loadConfig(
      {
        PORT: '0',
        DOH_ENABLED: '1',
        DOH_URL: doh.url,
        DOH_FORMAT: 'wire',
        BLOCK_PRIVATE: '0',
        ALLOWED_PORTS: '*',
        SNI_MODE: 'enforce',
        ECH_POLICY: 'allow',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      // 1. Matching PQ-sized fragmented ClientHello -> allowed and forwarded intact
      const goodHello = buildClientHelloRecord({ sni: 'allowed.test', paddingBytes: 1800 });
      const r1 = await sendRawConnect(port, `allowed.test:${upPort}`);
      assert.match(r1.statusLine, /^HTTP\/1\.1 200 /);
      const reply1 = await new Promise<string>((resolve) => {
        const parts: Buffer[] = [];
        r1.socket.on('data', (d) => parts.push(d));
        r1.socket.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
        r1.socket.write(goodHello.subarray(0, 900));
        setTimeout(() => r1.socket.write(goodHello.subarray(900)), 15);
      });
      assert.equal(reply1, 'SERVER_HELLO_OK');
      assert.equal(upstreamReceivedBytes, goodHello.length);

      // 2. Domain fronting mismatch (CONNECT allowed.test, SNI evil.test) -> blocked!
      const prevBytes = upstreamReceivedBytes;
      const badHello = buildClientHelloRecord({ sni: 'evil.test' });
      const r2 = await sendRawConnect(port, `allowed.test:${upPort}`);
      await new Promise<void>((resolve) => {
        r2.socket.on('close', () => resolve());
        r2.socket.on('error', () => {});
        r2.socket.write(badHello);
      });
      assert.equal(upstreamReceivedBytes, prevBytes, 'mismatched ClientHello must not reach upstream');

      // 3. Real ECH ClientHello (valid RFC 9849 outer + outer SNI != CONNECT host) -> allowed under ECH_POLICY=allow
      const echHello = buildClientHelloRecord({ sni: 'cloudflare-ech.com', includeEch: true });
      const r3 = await sendRawConnect(port, `allowed.test:${upPort}`);
      const reply3 = await new Promise<string>((resolve) => {
        const parts: Buffer[] = [];
        r3.socket.on('data', (d) => parts.push(d));
        r3.socket.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
        r3.socket.write(echHello);
      });
      assert.equal(reply3, 'SERVER_HELLO_OK');

      // 4. Forged/dummy 0xfe0d bypass attempt with mismatched SNI -> BLOCKED even under ECH_POLICY=allow!
      const bytesBeforeBypass = upstreamReceivedBytes;
      const forgedHello = buildClientHelloRecord({ sni: 'evil.test', includeMalformedEch: true });
      const r4 = await sendRawConnect(port, `allowed.test:${upPort}`);
      await new Promise<void>((resolve) => {
        r4.socket.on('close', () => resolve());
        r4.socket.on('error', () => {});
        r4.socket.write(forgedHello);
      });
      assert.equal(
        upstreamReceivedBytes,
        bytesBeforeBypass,
        'forged 0xfe0d extension must NOT bypass SNI_MODE=enforce'
      );
    } finally {
      await proxy.stop();
      await doh.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it('tracks per-client concurrency accurately across closes and enforces 429', async () => {
    const holdSockets: net.Socket[] = [];
    const upstream = net.createServer((s) => holdSockets.push(s));
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
    const upPort = (upstream.address() as AddressInfo).port;

    const config = loadConfig(
      {
        PORT: '0',
        DOH_ENABLED: '0',
        BLOCK_PRIVATE: '0',
        ALLOWED_PORTS: '*',
        MAX_CONNS_PER_CLIENT: '2',
        MAX_CONNS_PER_IP: '2',
        RATE_LIMIT_PER_MIN: '0',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      const t1 = await sendRawConnect(port, `127.0.0.1:${upPort}`);
      const t2 = await sendRawConnect(port, `127.0.0.1:${upPort}`);
      assert.match(t1.statusLine, /^HTTP\/1\.1 200 /);
      assert.match(t2.statusLine, /^HTTP\/1\.1 200 /);

      // 3rd concurrent tunnel must get 429
      const t3 = await sendRawConnect(port, `127.0.0.1:${upPort}`);
      t3.socket.destroy();
      assert.match(t3.statusLine, /^HTTP\/1\.1 429 /);

      // Close 1st tunnel -> count must go from 2 to 1 (NOT 0!)
      t1.socket.destroy();
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(proxy.rateLimiter.getStats().activeGlobal, 1);

      // Opening 1 more succeeds (back to 2), and another gets 429
      const t4 = await sendRawConnect(port, `127.0.0.1:${upPort}`);
      assert.match(t4.statusLine, /^HTTP\/1\.1 200 /);
      const t5 = await sendRawConnect(port, `127.0.0.1:${upPort}`);
      t5.socket.destroy();
      assert.match(t5.statusLine, /^HTTP\/1\.1 429 /);

      t2.socket.destroy();
      t4.socket.destroy();
    } finally {
      for (const s of holdSockets) s.destroy();
      await proxy.stop();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it('rejects ECH mismatch under ECH_POLICY=reject, allows GREASE ECH on matching SNI, and drains cleanly', async () => {
    let upstreamHits = 0;
    const holdSockets: net.Socket[] = [];
    const upstream = net.createServer((s) => {
      holdSockets.push(s);
      s.on('data', () => {
        upstreamHits += 1;
        s.end('GREASE_OK');
      });
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
    const upPort = (upstream.address() as AddressInfo).port;

    const doh = await startMockDohServer({ 'ech-reject.test': ['127.0.0.1'] });
    const config = loadConfig(
      {
        PORT: '0',
        DOH_ENABLED: '1',
        DOH_URL: doh.url,
        DOH_FORMAT: 'wire',
        BLOCK_PRIVATE: '0',
        ALLOWED_PORTS: '*',
        SNI_MODE: 'enforce',
        ECH_POLICY: 'reject',
        SHUTDOWN_TIMEOUT_MS: '300',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      // 1. Real ECH with mismatched outer SNI -> blocked under ECH_POLICY=reject
      const echMismatch = buildClientHelloRecord({ sni: 'cloudflare-ech.com', includeEch: true });
      const res = await sendRawConnect(port, `ech-reject.test:${upPort}`);
      await new Promise<void>((resolve) => {
        res.socket.on('close', () => resolve());
        res.socket.on('error', () => {});
        res.socket.write(echMismatch);
      });
      assert.equal(upstreamHits, 0, 'ECH mismatch must be blocked under ECH_POLICY=reject');

      // 2. Chrome/Firefox GREASE 0xfe0d with MATCHING plaintext SNI -> allowed even under ECH_POLICY=reject!
      const greaseMatch = buildClientHelloRecord({ sni: 'ech-reject.test', includeEch: true });
      const resGrease = await sendRawConnect(port, `ech-reject.test:${upPort}`);
      const greaseReply = await new Promise<string>((resolve) => {
        const parts: Buffer[] = [];
        resGrease.socket.on('data', (d) => parts.push(d));
        resGrease.socket.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
        resGrease.socket.write(greaseMatch);
      });
      assert.equal(greaseReply, 'GREASE_OK');
      assert.equal(upstreamHits, 1);

      // 3. Open an active tunnel, initiate stop(), verify graceful force-close completes promptly
      const live = await sendRawConnect(port, `127.0.0.1:${upPort}`);
      assert.match(live.statusLine, /^HTTP\/1\.1 200 /);
      const stopStart = Date.now();
      await proxy.stop(200);
      assert.ok(Date.now() - stopStart < 1500, 'graceful shutdown should complete within timeout');
      live.socket.destroy();
    } finally {
      for (const s of holdSockets) s.destroy();
      await doh.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });

  it('enforces rate limits BEFORE Auth and BEFORE DoH (stops brute-force & DoH amplification)', async () => {
    const doh = await startMockDohServer({});
    const config = loadConfig(
      {
        PORT: '0',
        PROXY_USER: 'admin',
        PROXY_PASS: 'secret',
        DOH_ENABLED: '1',
        DOH_URL: doh.url,
        DOH_FORMAT: 'wire',
        ALLOWED_PORTS: '443',
        RATE_LIMIT_PER_MIN: '60',
        RATE_LIMIT_BURST: '2',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      // 1. Unauthenticated brute-force flood: first 2 get 407, 3rd gets 429 + Retry-After before Auth
      const a1 = await sendRawConnect(port, 'example.com:443');
      a1.socket.destroy();
      const a2 = await sendRawConnect(port, 'example.com:443');
      a2.socket.destroy();
      const a3 = await sendRawConnect(port, 'example.com:443');
      a3.socket.destroy();

      assert.match(a1.statusLine, /^HTTP\/1\.1 407 /);
      assert.match(a2.statusLine, /^HTTP\/1\.1 407 /);
      assert.match(a3.statusLine, /^HTTP\/1\.1 429 /);
      assert.match(a3.headers, /Retry-After:\s*\d+/i);
      assert.equal(doh.getQueryCount(), 0, 'unauthenticated flood must never trigger DoH');
      assert.equal(proxy.rateLimiter.getStats().activeGlobal, 0, 'rejected handshakes must release client lease');
    } finally {
      await proxy.stop();
      await doh.close();
    }

    // 2. Authenticated NXDOMAIN flood: rate limiter stops requests BEFORE DoH amplification
    const doh2 = await startMockDohServer({});
    const config2 = loadConfig(
      {
        PORT: '0',
        PROXY_USER: 'admin',
        PROXY_PASS: 'secret',
        DOH_ENABLED: '1',
        DOH_URL: doh2.url,
        DOH_FORMAT: 'wire',
        ALLOWED_PORTS: '443',
        RATE_LIMIT_PER_MIN: '60',
        RATE_LIMIT_BURST: '2',
        LOG_LEVEL: 'silent',
      },
      { checkTlsFiles: false }
    );
    const proxy2 = createProxyServer(config2);
    const { port: port2 } = await proxy2.start();
    const authHdr = { 'Proxy-Authorization': `Basic ${Buffer.from('admin:secret').toString('base64')}` };

    try {
      const n1 = await sendRawConnect(port2, 'rand-1.invalid:443', authHdr);
      n1.socket.destroy();
      const n2 = await sendRawConnect(port2, 'rand-2.invalid:443', authHdr);
      n2.socket.destroy();
      const queriesAfterTwo = doh2.getQueryCount();
      assert.ok(queriesAfterTwo > 0);

      const n3 = await sendRawConnect(port2, 'rand-3.invalid:443', authHdr);
      n3.socket.destroy();
      const n4 = await sendRawConnect(port2, 'rand-4.invalid:443', authHdr);
      n4.socket.destroy();

      assert.match(n1.statusLine, /^HTTP\/1\.1 502 /);
      assert.match(n2.statusLine, /^HTTP\/1\.1 502 /);
      assert.match(n3.statusLine, /^HTTP\/1\.1 429 /);
      assert.match(n4.statusLine, /^HTTP\/1\.1 429 /);
      assert.equal(doh2.getQueryCount(), queriesAfterTwo, 'rate-limited requests must not hit DoH');
      assert.equal(proxy2.rateLimiter.getStats().activeGlobal, 0);
    } finally {
      await proxy2.stop();
      await doh2.close();
    }
  });

  it('hardens pre-CONNECT server timeouts, maxConnections, and malformed HTTP clientError', async () => {
    const config = loadConfig(
      { PORT: '0', MAX_GLOBAL_CONNS: '50', LOG_LEVEL: 'silent' },
      { checkTlsFiles: false }
    );
    const proxy = createProxyServer(config);
    const { port } = await proxy.start();

    try {
      assert.equal(proxy.server.headersTimeout, 10_000);
      assert.equal(proxy.server.requestTimeout, 15_000);
      assert.equal(proxy.server.keepAliveTimeout, 5_000);
      assert.equal(proxy.server.maxConnections, 150);

      // Send malformed raw HTTP and verify 400 Bad Request + clean socket closure
      const rawResp = await new Promise<string>((resolve, reject) => {
        const s = net.connect({ host: '127.0.0.1', port }, () => {
          s.write('GARBAGE BAD REQUEST\r\n\r\n');
        });
        let data = '';
        s.on('data', (d) => (data += d.toString('utf8')));
        s.on('close', () => resolve(data));
        s.on('error', reject);
      });
      assert.match(rawResp, /^HTTP\/1\.1 400 Bad Request/);
    } finally {
      await proxy.stop();
    }
  });
});
