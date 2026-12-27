import fs from 'node:fs';

export type DohFormat = 'wire' | 'json';
export type SniMode = 'off' | 'warn' | 'enforce';
export type EchPolicy = 'allow' | 'warn' | 'reject';
export type LogLevel = 'silent' | 'error' | 'info' | 'debug';

export interface ProxyConfig {
  host: string;
  port: number;
  tls: { keyPath: string; certPath: string } | null;
  auth: { user: string; pass: string } | null;

  dohEnabled: boolean;
  dohUrl: string;
  dohFormat: DohFormat;
  dohTimeoutMs: number;

  dnsCacheTtlMs: number;
  dnsCacheMinTtlMs: number;
  dnsCacheMaxEntries: number;

  blockPrivate: boolean;
  strictAuthority: boolean;
  allowedPorts: Set<number> | 'all';
  allowDomains: string[];
  denyDomains: string[];

  sniMode: SniMode;
  echPolicy: EchPolicy;
  sniTimeoutMs: number;

  maxGlobalConns: number;
  maxConnsPerClient: number;
  maxConnsPerIp: number;
  rateLimitPerMin: number;
  rateLimitBurst: number;

  connectTimeoutMs: number;
  idleTimeoutMs: number;
  shutdownTimeoutMs: number;

  metricsEnabled: boolean;
  logLevel: LogLevel;
}

function parseIntStrict(
  env: NodeJS.ProcessEnv,
  key: string,
  fallback: number,
  min: number,
  max: number
): number {
  const raw = env[key];
  if (raw === undefined || raw.trim() === '') return fallback;
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid integer for ${key}: "${raw}"`);
  }
  const n = Number(raw.trim());
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${key} must be between ${min} and ${max}, got ${raw}`);
  }
  return n;
}

function parseBoolFlag(env: NodeJS.ProcessEnv, key: string, fallback: boolean): boolean {
  const raw = env[key];
  if (raw === undefined || raw.trim() === '') return fallback;
  const v = raw.trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes') return true;
  if (v === '0' || v === 'false' || v === 'no') return false;
  throw new Error(`Invalid boolean for ${key}: "${raw}" (use 1/0 or true/false)`);
}

function parseEnum<T extends string>(
  env: NodeJS.ProcessEnv,
  key: string,
  allowed: readonly T[],
  fallback: T
): T {
  const raw = env[key];
  if (raw === undefined || raw.trim() === '') return fallback;
  const v = raw.trim().toLowerCase() as T;
  if (!allowed.includes(v)) {
    throw new Error(`Invalid ${key}: "${raw}" (expected one of: ${allowed.join(', ')})`);
  }
  return v;
}

function parseAllowedPorts(env: NodeJS.ProcessEnv): Set<number> | 'all' {
  const raw = env.ALLOWED_PORTS;
  if (raw === undefined || raw.trim() === '') return new Set([443]);
  const trimmed = raw.trim();
  if (trimmed === '*') return 'all';

  const ports = new Set<number>();
  for (const part of trimmed.split(',')) {
    const pStr = part.trim();
    if (!pStr) continue;
    if (!/^\d+$/.test(pStr)) {
      throw new Error(`Invalid port in ALLOWED_PORTS: "${pStr}"`);
    }
    const p = Number(pStr);
    if (p < 1 || p > 65535) {
      throw new Error(`Port out of range in ALLOWED_PORTS: ${p}`);
    }
    ports.add(p);
  }
  if (ports.size === 0) {
    throw new Error('ALLOWED_PORTS must specify at least one port or "*"');
  }
  return ports;
}

function parseList(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  return raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export function loadDotenv(): void {
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    require('dotenv').config();
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException)?.code !== 'MODULE_NOT_FOUND') {
      throw err;
    }
  }
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env,
  options: { checkTlsFiles?: boolean } = {}
): ProxyConfig {
  const keyPath = env.PROXY_TLS_KEY?.trim() || '';
  const certPath = env.PROXY_TLS_CERT?.trim() || '';
  if (Boolean(keyPath) !== Boolean(certPath)) {
    throw new Error('Both PROXY_TLS_KEY and PROXY_TLS_CERT must be set together');
  }
  const tls = keyPath && certPath ? { keyPath, certPath } : null;
  if (tls && options.checkTlsFiles !== false) {
    if (!fs.existsSync(tls.keyPath)) {
      throw new Error(`PROXY_TLS_KEY file not found: ${tls.keyPath}`);
    }
    if (!fs.existsSync(tls.certPath)) {
      throw new Error(`PROXY_TLS_CERT file not found: ${tls.certPath}`);
    }
  }

  const user = env.PROXY_USER ?? '';
  const pass = env.PROXY_PASS ?? '';
  if (Boolean(user) !== Boolean(pass)) {
    throw new Error('Both PROXY_USER and PROXY_PASS must be set together');
  }
  const auth = user && pass ? { user, pass } : null;

  const host = (env.HOST || '127.0.0.1').trim();
  if (!host) throw new Error('HOST cannot be empty');

  const defaultPort = tls ? 8443 : 8080;
  const port = parseIntStrict(env, 'PORT', defaultPort, 0, 65535);

  const dohEnabled = parseBoolFlag(env, 'DOH_ENABLED', true);
  const dohUrl = (env.DOH_URL || 'https://cloudflare-dns.com/dns-query').trim();
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(dohUrl);
  } catch {
    throw new Error(`Invalid DOH_URL: "${dohUrl}"`);
  }
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new Error(`DOH_URL must use http: or https:, got "${parsedUrl.protocol}"`);
  }

  const dohFormat = parseEnum<DohFormat>(env, 'DOH_FORMAT', ['wire', 'json'], 'wire');
  const dohTimeoutMs = parseIntStrict(env, 'DOH_TIMEOUT_MS', 3_000, 100, 60_000);

  const dnsCacheTtlMs = parseIntStrict(env, 'DNS_CACHE_TTL_MS', 60_000, 0, 86_400_000);
  const dnsCacheMinTtlMs = parseIntStrict(
    env,
    'DNS_CACHE_MIN_TTL_MS',
    Math.min(5_000, dnsCacheTtlMs),
    0,
    Math.max(dnsCacheTtlMs, 0)
  );
  const dnsCacheMaxEntries = parseIntStrict(env, 'DNS_CACHE_MAX_ENTRIES', 2_000, 1, 100_000);

  const blockPrivate = parseBoolFlag(env, 'BLOCK_PRIVATE', true);
  const strictAuthority = parseBoolFlag(env, 'STRICT_AUTHORITY', true);
  const allowedPorts = parseAllowedPorts(env);
  const allowDomains = parseList(env.ALLOW_DOMAINS);
  const denyDomains = parseList(env.DENY_DOMAINS);

  const sniMode = parseEnum<SniMode>(env, 'SNI_MODE', ['off', 'warn', 'enforce'], 'off');
  const echPolicy = parseEnum<EchPolicy>(env, 'ECH_POLICY', ['allow', 'warn', 'reject'], 'allow');
  const sniTimeoutMs = parseIntStrict(env, 'SNI_TIMEOUT_MS', 5_000, 200, 60_000);

  const maxGlobalConns = parseIntStrict(env, 'MAX_GLOBAL_CONNS', 1_000, 1, 100_000);
  const maxConnsPerClient = parseIntStrict(env, 'MAX_CONNS_PER_CLIENT', 100, 1, 100_000);
  const maxConnsPerIp = parseIntStrict(env, 'MAX_CONNS_PER_IP', 50, 0, 100_000);
  const rateLimitPerMin = parseIntStrict(env, 'RATE_LIMIT_PER_MIN', 300, 0, 1_000_000);
  const rateLimitBurst = parseIntStrict(env, 'RATE_LIMIT_BURST', 60, 1, 100_000);

  const connectTimeoutMs = parseIntStrict(env, 'CONNECT_TIMEOUT_MS', 10_000, 100, 120_000);
  const idleTimeoutMs = parseIntStrict(env, 'IDLE_TIMEOUT_MS', 120_000, 1_000, 3_600_000);
  const shutdownTimeoutMs = parseIntStrict(env, 'SHUTDOWN_TIMEOUT_MS', 10_000, 100, 120_000);

  const metricsEnabled = parseBoolFlag(env, 'METRICS_ENABLED', true);
  const logLevel = parseEnum<LogLevel>(env, 'LOG_LEVEL', ['silent', 'error', 'info', 'debug'], 'info');

  return {
    host,
    port,
    tls,
    auth,
    dohEnabled,
    dohUrl,
    dohFormat,
    dohTimeoutMs,
    dnsCacheTtlMs,
    dnsCacheMinTtlMs,
    dnsCacheMaxEntries,
    blockPrivate,
    strictAuthority,
    allowedPorts,
    allowDomains,
    denyDomains,
    sniMode,
    echPolicy,
    sniTimeoutMs,
    maxGlobalConns,
    maxConnsPerClient,
    maxConnsPerIp,
    rateLimitPerMin,
    rateLimitBurst,
    connectTimeoutMs,
    idleTimeoutMs,
    shutdownTimeoutMs,
    metricsEnabled,
    logLevel,
  };
}
