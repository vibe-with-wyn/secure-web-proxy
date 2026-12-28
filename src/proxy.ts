import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { AddressInfo } from 'node:net';
import { createAuthenticator } from './auth';
import { ProxyConfig } from './config';
import { DnsResolver } from './dns';
import { classifyIp, normalizeClientIp } from './ip';
import { evaluateDestinationPolicy, parseConnectAuthority } from './policy';
import { RateLimiter } from './ratelimit';
import { MAX_SNI_INSPECT_BYTES, parseClientHello } from './sni';
import { createLogger, Logger, MetricsRegistry, TunnelOutcome } from './telemetry';

export interface ProxyDependencies {
  logger?: Logger;
  metrics?: MetricsRegistry;
  resolver?: DnsResolver;
  rateLimiter?: RateLimiter;
}

export interface ProxyInstance {
  readonly server: http.Server | https.Server;
  readonly metrics: MetricsRegistry;
  readonly resolver: DnsResolver;
  readonly rateLimiter: RateLimiter;
  start(): Promise<AddressInfo>;
  stop(timeoutMs?: number): Promise<void>;
  address(): AddressInfo | null;
}

const REJECT_FLUSH_TIMEOUT_MS = 2_000;
const PRE_CONNECT_HEADERS_TIMEOUT_MS = 10_000;
const PRE_CONNECT_REQUEST_TIMEOUT_MS = 15_000;
const PRE_CONNECT_KEEPALIVE_TIMEOUT_MS = 5_000;
const TLS_HANDSHAKE_TIMEOUT_MS = 10_000;

function writeHttpError(
  socket: net.Socket,
  status: number,
  reason: string,
  extraHeaders: Record<string, string> = {}
): void {
  if (socket.destroyed || !socket.writable) return;
  let raw = `HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n`;
  for (const [k, v] of Object.entries(extraHeaders)) {
    raw += `${k}: ${v}\r\n`;
  }
  raw += '\r\n';
  try {
    const flushTimer = setTimeout(() => {
      if (!socket.destroyed) socket.destroy();
    }, REJECT_FLUSH_TIMEOUT_MS);
    flushTimer.unref();

    const cleanup = () => {
      clearTimeout(flushTimer);
      if (!socket.destroyed) socket.destroy();
    };
    socket.once('finish', cleanup);
    socket.once('close', () => clearTimeout(flushTimer));
    socket.end(raw);
  } catch {
    socket.destroy();
  }
}

/**
 * Connects to the first reachable IP in a validated list (multi-IP failover).
 * Always clears connect timers and aborts cleanly if the client drops mid-dial.
 */
async function connectWithFailover(
  ips: string[],
  port: number,
  timeoutMs: number,
  isAborted: () => boolean
): Promise<{ socket: net.Socket; ip: string }> {
  let lastError: Error = new Error('no_ips');

  for (const ip of ips) {
    if (isAborted()) {
      throw new Error('client_aborted');
    }

    try {
      const socket = await new Promise<net.Socket>((resolve, reject) => {
        const sock = net.connect({ host: ip, port, allowHalfOpen: true });
        sock.setNoDelay(true);

        const cleanup = () => {
          clearTimeout(timer);
          sock.removeListener('connect', onConnect);
          sock.removeListener('error', onError);
          sock.removeListener('close', onClose);
        };

        const onConnect = () => {
          cleanup();
          if (isAborted()) {
            sock.destroy();
            reject(new Error('client_aborted'));
            return;
          }
          resolve(sock);
        };

        const onError = (err: Error) => {
          cleanup();
          sock.destroy();
          reject(err);
        };

        const onClose = () => {
          cleanup();
          reject(new Error('upstream_closed_before_connect'));
        };

        const timer = setTimeout(() => {
          cleanup();
          sock.destroy();
          reject(new Error('connect_timeout'));
        }, timeoutMs);

        sock.once('connect', onConnect);
        sock.once('error', onError);
        sock.once('close', onClose);
      });

      return { socket, ip };
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
      if (lastError.message === 'client_aborted') throw lastError;
    }
  }

  throw lastError;
}

export function createProxyServer(
  config: ProxyConfig,
  deps: ProxyDependencies = {}
): ProxyInstance {
  const logger = deps.logger ?? createLogger(config.logLevel);
  const metrics = deps.metrics ?? new MetricsRegistry();
  const authenticator = createAuthenticator(config.auth);
  const resolver =
    deps.resolver ??
    new DnsResolver({
      dohEnabled: config.dohEnabled,
      dohUrl: config.dohUrl,
      dohFormat: config.dohFormat,
      dohTimeoutMs: config.dohTimeoutMs,
      cacheTtlMs: config.dnsCacheTtlMs,
      cacheMinTtlMs: config.dnsCacheMinTtlMs,
      cacheMaxEntries: config.dnsCacheMaxEntries,
    });
  const rateLimiter =
    deps.rateLimiter ??
    new RateLimiter({
      maxGlobalConns: config.maxGlobalConns,
      maxConnsPerClient: config.maxConnsPerClient,
      maxConnsPerIp: config.maxConnsPerIp,
      rateLimitPerMin: config.rateLimitPerMin,
      rateLimitBurst: config.rateLimitBurst,
    });

  let shuttingDown = false;
  const activeTunnels = new Set<() => void>();

  const requestHandler = (req: http.IncomingMessage, res: http.ServerResponse) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('ok');
      return;
    }

    if (req.method === 'GET' && req.url === '/ready') {
      if (shuttingDown) {
        res.writeHead(503, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('draining');
      } else {
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('ready');
      }
      return;
    }

    if (config.metricsEnabled && req.method === 'GET' && req.url === '/metrics') {
      res.writeHead(200, {
        'content-type': 'text/plain; version=0.0.4; charset=utf-8',
      });
      res.end(metrics.toPrometheus());
      return;
    }

    res.writeHead(405, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Method Not Allowed');
  };

  const server: http.Server | https.Server = config.tls
    ? https.createServer(
        {
          key: fs.readFileSync(config.tls.keyPath),
          cert: fs.readFileSync(config.tls.certPath),
          handshakeTimeout: TLS_HANDSHAKE_TIMEOUT_MS,
          minVersion: 'TLSv1.2',
        },
        requestHandler
      )
    : http.createServer(requestHandler);

  // Harden pre-CONNECT and idle HTTP sockets against Slowloris / FD exhaustion
  server.headersTimeout = PRE_CONNECT_HEADERS_TIMEOUT_MS;
  server.requestTimeout = PRE_CONNECT_REQUEST_TIMEOUT_MS;
  server.keepAliveTimeout = PRE_CONNECT_KEEPALIVE_TIMEOUT_MS;
  server.maxConnections = Math.max(config.maxGlobalConns * 2, config.maxGlobalConns + 100);

  if (config.tls) {
    (server as https.Server).on('tlsClientError', (err: Error, tlsSocket) => {
      logger.debug('tls_client_error', { error: err.message });
      if (!tlsSocket.destroyed) tlsSocket.destroy();
    });
  }

  server.on('clientError', (err: NodeJS.ErrnoException, socket) => {
    logger.debug('client_http_error', { error: err.message, code: err.code });
    if (err.code === 'ECONNRESET' || !socket.writable || socket.destroyed) {
      if (!socket.destroyed) socket.destroy();
      return;
    }
    const flushTimer = setTimeout(() => {
      if (!socket.destroyed) socket.destroy();
    }, REJECT_FLUSH_TIMEOUT_MS);
    flushTimer.unref();
    socket.once('finish', () => {
      clearTimeout(flushTimer);
      if (!socket.destroyed) socket.destroy();
    });
    socket.once('close', () => clearTimeout(flushTimer));
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  });

  server.on('connect', async (req: http.IncomingMessage, clientSocket: net.Socket, head: Buffer) => {
    const id = crypto.randomBytes(6).toString('hex');
    const startedAt = Date.now();
    const clientIp = normalizeClientIp(clientSocket.remoteAddress);
    const rawAuthority = req.url || '';

    // Attach error handler immediately BEFORE any await so early client resets never crash Node
    let clientGone = false;
    clientSocket.on('error', (err) => {
      clientGone = true;
      logger.debug('client_socket_error', { id, clientIp, error: err.message });
    });
    clientSocket.on('close', () => {
      clientGone = true;
    });

    let releaseClientLease: (() => void) | null = null;
    let releaseTargetLease: (() => void) | null = null;
    const releaseAllLeases = () => {
      releaseTargetLease?.();
      releaseClientLease?.();
    };

    const rejectHandshake = (
      status: number,
      reasonText: string,
      outcome: TunnelOutcome,
      detail: string,
      extraHeaders: Record<string, string> = {}
    ) => {
      releaseAllLeases();
      metrics.recordOutcome(outcome);
      logger.info('connect_rejected', {
        id,
        clientIp,
        authority: rawAuthority.slice(0, 300),
        status,
        outcome,
        detail,
        durationMs: Date.now() - startedAt,
      });
      writeHttpError(clientSocket, status, reasonText, extraHeaders);
    };

    // 1. Graceful shutdown guard
    if (shuttingDown) {
      rejectHandshake(503, 'Service Unavailable', 'draining', 'server_shutting_down');
      return;
    }

    // 2. Phase-1 rate limiting BEFORE Auth & DNS (stops credential brute-force and DoH floods)
    const clientLease = rateLimiter.acquireClient(clientIp);
    if (!clientLease.allowed) {
      const extra: Record<string, string> = {};
      if (clientLease.retryAfterSec !== undefined) {
        extra['Retry-After'] = String(clientLease.retryAfterSec);
      }
      rejectHandshake(
        clientLease.status,
        clientLease.status === 429 ? 'Too Many Requests' : 'Service Unavailable',
        'rate_limited',
        clientLease.reason,
        extra
      );
      return;
    }
    releaseClientLease = clientLease.release;

    // 3. Timing-safe Basic authentication (RFC 7617)
    if (!authenticator.verify(req)) {
      rejectHandshake(407, 'Proxy Authentication Required', 'auth_failed', 'invalid_credentials', {
        'Proxy-Authenticate': 'Basic realm="Secure Web Proxy"',
      });
      return;
    }

    // 4. Strict RFC 9110 §9.3.6 authority-form parsing
    const parsed = parseConnectAuthority(rawAuthority, config.strictAuthority);
    if (!parsed) {
      rejectHandshake(400, 'Bad Request', 'bad_request', 'invalid_authority');
      return;
    }

    // 5. Destination ACLs (port allowlist + normalized domain allow/deny)
    const policy = evaluateDestinationPolicy(parsed, config);
    if (!policy.allowed) {
      rejectHandshake(policy.status, 'Forbidden', 'policy_blocked', policy.reason);
      return;
    }

    // 6. Resolve host BEFORE connecting (DoH or system DNS) and fail closed on empty/error
    let resolvedIps: string[];
    try {
      const res = await resolver.resolve(parsed.host);
      resolvedIps = res.ips;
      metrics.recordDns(
        res.source === 'cache'
          ? 'cache_hit'
          : res.source === 'doh'
            ? 'doh_ok'
            : res.source === 'system'
              ? 'system_ok'
              : 'literal'
      );
    } catch (err) {
      metrics.recordDns('error');
      rejectHandshake(
        502,
        'Bad Gateway',
        'dns_failed',
        err instanceof Error ? err.message : 'dns_error'
      );
      return;
    }

    if (clientGone || clientSocket.destroyed) {
      releaseAllLeases();
      return;
    }

    // Fail closed: NEVER call net.connect({ host: null })
    if (resolvedIps.length === 0) {
      rejectHandshake(502, 'Bad Gateway', 'dns_failed', 'no_records');
      return;
    }

    // 7. RFC 6890 SSRF defense: reject if ANY resolved IP is non-globally-reachable
    for (const ip of resolvedIps) {
      const check = classifyIp(ip, config.blockPrivate);
      if (check.blocked) {
        rejectHandshake(
          403,
          'Forbidden',
          'ssrf_blocked',
          `${ip}:${check.reason ?? 'blocked_ip'}`
        );
        return;
      }
    }

    // 8. Phase-2 per-destination IP concurrency cap
    const primaryIp = resolvedIps[0];
    const targetLease = rateLimiter.acquireTarget(primaryIp);
    if (!targetLease.allowed) {
      rejectHandshake(
        targetLease.status,
        'Too Many Requests',
        'rate_limited',
        targetLease.reason
      );
      return;
    }
    releaseTargetLease = targetLease.release;

    // 9. Dial pinned verified IP(s) with multi-IP failover
    let upstream: net.Socket;
    let connectedIp: string;
    try {
      const conn = await connectWithFailover(
        resolvedIps,
        parsed.port,
        config.connectTimeoutMs,
        () => clientGone || clientSocket.destroyed || shuttingDown
      );
      upstream = conn.socket;
      connectedIp = conn.ip;
    } catch (err) {
      if (!clientGone && !clientSocket.destroyed) {
        rejectHandshake(
          502,
          'Bad Gateway',
          'upstream_failed',
          err instanceof Error ? err.message : 'connect_failed'
        );
      } else {
        releaseAllLeases();
      }
      return;
    }

    if (clientGone || clientSocket.destroyed || shuttingDown) {
      upstream.destroy();
      releaseAllLeases();
      return;
    }

    // 9. Transition cleanly to TUNNELING state
    // RFC 9110 §9.3.6: 2xx CONNECT response MUST NOT include Content-Length or Transfer-Encoding
    let bytesC2U = 0;
    let bytesU2C = 0;
    let outcome: TunnelOutcome = 'ok';
    let sniNote: string | undefined;
    let finalized = false;

    const forceClose = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!upstream.destroyed) upstream.destroy();
    };

    activeTunnels.add(forceClose);
    metrics.incActiveTunnels();

    const finalize = () => {
      if (finalized) return;
      finalized = true;

      activeTunnels.delete(forceClose);
      releaseAllLeases();
      metrics.decActiveTunnels();
      metrics.recordBytes(bytesC2U, bytesU2C);
      metrics.recordOutcome(outcome);

      logger.info('tunnel_closed', {
        id,
        clientIp,
        host: parsed.host,
        port: parsed.port,
        resolvedIp: connectedIp,
        outcome,
        ...(sniNote ? { sni: sniNote } : {}),
        bytesIn: bytesC2U,
        bytesOut: bytesU2C,
        durationMs: Date.now() - startedAt,
      });
    };

    try {
      clientSocket.allowHalfOpen = true;
      clientSocket.setNoDelay(true);
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    } catch {
      forceClose();
      finalize();
      return;
    }

    // Once TUNNELING begins, NEVER write HTTP error text into raw TLS bytes
    upstream.on('error', (err) => {
      logger.debug('upstream_socket_error', { id, resolvedIp: connectedIp, error: err.message });
      if (!clientSocket.destroyed) clientSocket.destroy();
    });

    clientSocket.on('error', () => {
      if (!upstream.destroyed) upstream.destroy();
    });

    upstream.setTimeout(config.idleTimeoutMs, () => {
      logger.debug('upstream_idle_timeout', { id, resolvedIp: connectedIp });
      forceClose();
    });
    clientSocket.setTimeout(config.idleTimeoutMs, () => {
      logger.debug('client_idle_timeout', { id, clientIp });
      forceClose();
    });

    // Track full closure of both sides for clean teardown
    let clientClosed = false;
    let upstreamClosed = false;

    clientSocket.on('close', () => {
      clientClosed = true;
      if (!upstream.destroyed) upstream.destroy();
      if (upstreamClosed || upstream.destroyed) finalize();
    });

    upstream.on('close', (hadError) => {
      upstreamClosed = true;
      if (!clientSocket.destroyed) {
        if (hadError) {
          clientSocket.destroy();
        } else {
          // Flush any remaining buffered bytes to client before closing
          if (!clientSocket.writableEnded) clientSocket.end();
          if (clientSocket.writableFinished) {
            clientSocket.destroy();
          } else {
            clientSocket.once('finish', () => {
              if (!clientSocket.destroyed) clientSocket.destroy();
            });
          }
        }
      }
      if (clientClosed || clientSocket.destroyed) finalize();
    });

    const startRawRelay = (initialClientBytes?: Buffer) => {
      if (clientSocket.destroyed || upstream.destroyed) {
        forceClose();
        return;
      }

      // Forward any buffered ClientHello or pipelined `head` bytes first
      if (initialClientBytes && initialClientBytes.length > 0) {
        bytesC2U += initialClientBytes.length;
        const ok = upstream.write(initialClientBytes);
        if (!ok) clientSocket.pause();
      }

      // Direction 1: Client -> Upstream (explicit backpressure + byte counting)
      clientSocket.on('data', (chunk: Buffer) => {
        if (upstream.destroyed || !upstream.writable) return;
        bytesC2U += chunk.length;
        if (!upstream.write(chunk)) {
          clientSocket.pause();
        }
      });

      upstream.on('drain', () => {
        if (!clientSocket.destroyed) clientSocket.resume();
      });

      // Direction 2: Upstream -> Client (explicit backpressure + byte counting)
      upstream.on('data', (chunk: Buffer) => {
        if (clientSocket.destroyed || !clientSocket.writable) return;
        bytesU2C += chunk.length;
        if (!clientSocket.write(chunk)) {
          upstream.pause();
        }
      });

      clientSocket.on('drain', () => {
        if (!upstream.destroyed) upstream.resume();
      });

      // Clean TCP half-closure: propagate FIN via .end() rather than destroying immediately
      clientSocket.on('end', () => {
        if (!upstream.destroyed && upstream.writable) upstream.end();
      });

      upstream.on('end', () => {
        if (!clientSocket.destroyed && clientSocket.writable) clientSocket.end();
      });
    };

    // 10. Optional passive TLS ClientHello SNI + ECH inspection (domains only)
    if (config.sniMode !== 'off' && !parsed.isIpLiteral) {
      let buffered: Buffer = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
      let sniDone = false;

      const sniTimer = setTimeout(() => {
        if (sniDone) return;
        sniDone = true;
        clientSocket.removeListener('data', onInspectData);
        clientSocket.removeListener('end', onInspectEnd);
        sniNote = 'timeout';
        if (config.sniMode === 'enforce') {
          outcome = 'sni_blocked';
          metrics.recordSni('non_tls');
          forceClose();
        } else {
          startRawRelay(buffered);
        }
      }, config.sniTimeoutMs);

      const finishInspection = (allow: boolean) => {
        if (sniDone) return;
        sniDone = true;
        clearTimeout(sniTimer);
        clientSocket.removeListener('data', onInspectData);
        clientSocket.removeListener('end', onInspectEnd);
        if (allow) {
          startRawRelay(buffered);
        } else {
          outcome = 'sni_blocked';
          forceClose();
        }
      };

      const evaluateBuffer = () => {
        const res = parseClientHello(buffered);
        if (res.status === 'need_more') return;

        if (res.status === 'not_tls' || res.status === 'too_large') {
          metrics.recordSni('non_tls');
          sniNote = res.status;
          finishInspection(config.sniMode !== 'enforce');
          return;
        }

        // Valid TLS ClientHello parsed.
        // 1. Check exact SNI match FIRST so Chrome/Firefox GREASE 0xfe0d passes even under ECH_POLICY=reject.
        if (res.sni !== null && res.sni === parsed.host) {
          metrics.recordSni('match');
          sniNote = res.hasEch ? 'match(grease_ech)' : 'match';
          finishInspection(true);
          return;
        }

        // 2. Mismatched or missing SNI alongside a structurally valid RFC 9849 ECH outer extension.
        if (res.hasEch) {
          if (config.echPolicy === 'reject') {
            metrics.recordSni('ech_rejected');
            sniNote = `ech_rejected(outer=${res.sni ?? 'none'})`;
            finishInspection(config.sniMode !== 'enforce');
            return;
          }
          metrics.recordSni('ech_allowed');
          sniNote = `ech(outer=${res.sni ?? 'none'})`;
          if (config.echPolicy === 'warn') {
            logger.info('sni_ech_detected', {
              id,
              host: parsed.host,
              outerSni: res.sni,
            });
          }
          finishInspection(true);
          return;
        }

        // 3. Missing SNI with no valid ECH
        if (res.sni === null) {
          metrics.recordSni('missing');
          sniNote = 'missing';
          finishInspection(config.sniMode !== 'enforce');
          return;
        }

        // 4. SNI does not match CONNECT authority (includes forged/dummy 0xfe0d bypass attempts)
        metrics.recordSni('mismatch');
        sniNote = `mismatch(${res.sni})`;
        logger.info('sni_mismatch', {
          id,
          clientIp,
          connectHost: parsed.host,
          sniHost: res.sni,
          action: config.sniMode === 'enforce' ? 'blocked' : 'warned',
        });
        finishInspection(config.sniMode !== 'enforce');
      };

      const onInspectData = (chunk: Buffer) => {
        if (sniDone) return;
        if (buffered.length + chunk.length > MAX_SNI_INSPECT_BYTES) {
          metrics.recordSni('non_tls');
          sniNote = 'too_large';
          buffered = Buffer.concat([buffered, chunk]);
          finishInspection(config.sniMode !== 'enforce');
          return;
        }
        buffered = buffered.length === 0 ? chunk : Buffer.concat([buffered, chunk]);
        evaluateBuffer();
      };

      const onInspectEnd = () => {
        if (sniDone) return;
        finishInspection(false);
      };

      clientSocket.on('data', onInspectData);
      clientSocket.on('end', onInspectEnd);
      upstream.once('close', () => clearTimeout(sniTimer));
      clientSocket.once('close', () => clearTimeout(sniTimer));

      if (buffered.length > 0) {
        evaluateBuffer();
      }
      return;
    }

    startRawRelay(head && head.length > 0 ? head : undefined);
  });

  return {
    server,
    metrics,
    resolver,
    rateLimiter,

    start(): Promise<AddressInfo> {
      return new Promise((resolve, reject) => {
        const onError = (err: Error) => reject(err);
        server.once('error', onError);
        server.listen(config.port, config.host, () => {
          server.removeListener('error', onError);
          const addr = server.address() as AddressInfo;
          logger.info('proxy_started', {
            scheme: config.tls ? 'https' : 'http',
            host: addr.address,
            port: addr.port,
            tls: Boolean(config.tls),
            auth: authenticator.required,
            doh: config.dohEnabled ? config.dohFormat : 'system',
            blockPrivate: config.blockPrivate,
            allowedPorts:
              config.allowedPorts === 'all' ? '*' : Array.from(config.allowedPorts),
            sniMode: config.sniMode,
            echPolicy: config.echPolicy,
          });
          resolve(addr);
        });
      });
    },

    async stop(timeoutMs = config.shutdownTimeoutMs): Promise<void> {
      if (shuttingDown) return;
      shuttingDown = true;

      logger.info('proxy_shutting_down', { activeTunnels: activeTunnels.size });

      await new Promise<void>((resolve) => {
        let settled = false;
        const done = () => {
          if (settled) return;
          settled = true;
          clearTimeout(forceTimer);
          resolve();
        };

        const forceTimer = setTimeout(() => {
          for (const closeTunnel of Array.from(activeTunnels)) {
            closeTunnel();
          }
          done();
        }, timeoutMs);

        server.close(() => done());

        // If no tunnels are active, close idle keep-alive sockets immediately
        if (activeTunnels.size === 0 && typeof server.closeIdleConnections === 'function') {
          server.closeIdleConnections();
        }
      });
    },

    address(): AddressInfo | null {
      const addr = server.address();
      if (!addr || typeof addr === 'string') return null;
      return addr;
    },
  };
}
