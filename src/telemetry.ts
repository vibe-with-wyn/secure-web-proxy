import { LogLevel } from './config';

export type TunnelOutcome =
  | 'ok'
  | 'auth_failed'
  | 'bad_request'
  | 'policy_blocked'
  | 'ssrf_blocked'
  | 'rate_limited'
  | 'sni_blocked'
  | 'dns_failed'
  | 'upstream_failed'
  | 'draining';

export type DnsMetricResult = 'literal' | 'cache_hit' | 'doh_ok' | 'system_ok' | 'error';
export type SniMetricResult =
  | 'match'
  | 'mismatch'
  | 'ech_allowed'
  | 'ech_rejected'
  | 'non_tls'
  | 'missing';

const LEVEL_RANK: Record<LogLevel, number> = {
  silent: 0,
  error: 1,
  info: 2,
  debug: 3,
};

export interface Logger {
  error(event: string, fields?: Record<string, unknown>): void;
  info(event: string, fields?: Record<string, unknown>): void;
  debug(event: string, fields?: Record<string, unknown>): void;
}

export function createLogger(
  level: LogLevel,
  writer: (line: string, isError: boolean) => void = (line, isError) => {
    (isError ? process.stderr : process.stdout).write(`${line}\n`);
  }
): Logger {
  const rank = LEVEL_RANK[level];
  const emit = (lvl: Exclude<LogLevel, 'silent'>, event: string, fields?: Record<string, unknown>) => {
    if (rank < LEVEL_RANK[lvl]) return;
    const payload = {
      ts: new Date().toISOString(),
      level: lvl,
      event,
      ...fields,
    };
    writer(JSON.stringify(payload), lvl === 'error');
  };

  return {
    error: (event, fields) => emit('error', event, fields),
    info: (event, fields) => emit('info', event, fields),
    debug: (event, fields) => emit('debug', event, fields),
  };
}

export class MetricsRegistry {
  private readonly startedAt = Date.now();
  private activeTunnels = 0;
  private bytesClientToUpstream = 0;
  private bytesUpstreamToClient = 0;

  private readonly outcomes: Record<TunnelOutcome, number> = {
    ok: 0,
    auth_failed: 0,
    bad_request: 0,
    policy_blocked: 0,
    ssrf_blocked: 0,
    rate_limited: 0,
    sni_blocked: 0,
    dns_failed: 0,
    upstream_failed: 0,
    draining: 0,
  };

  private readonly dnsLookups: Record<DnsMetricResult, number> = {
    literal: 0,
    cache_hit: 0,
    doh_ok: 0,
    system_ok: 0,
    error: 0,
  };

  private readonly sniInspections: Record<SniMetricResult, number> = {
    match: 0,
    mismatch: 0,
    ech_allowed: 0,
    ech_rejected: 0,
    non_tls: 0,
    missing: 0,
  };

  incActiveTunnels(): void {
    this.activeTunnels += 1;
  }

  decActiveTunnels(): void {
    this.activeTunnels = Math.max(0, this.activeTunnels - 1);
  }

  recordOutcome(outcome: TunnelOutcome): void {
    this.outcomes[outcome] += 1;
  }

  recordBytes(clientToUpstream: number, upstreamToClient: number): void {
    this.bytesClientToUpstream += clientToUpstream;
    this.bytesUpstreamToClient += upstreamToClient;
  }

  recordDns(result: DnsMetricResult): void {
    this.dnsLookups[result] += 1;
  }

  recordSni(result: SniMetricResult): void {
    this.sniInspections[result] += 1;
  }

  toPrometheus(): string {
    const lines: string[] = [
      '# HELP swp_tunnels_active Currently open CONNECT tunnels',
      '# TYPE swp_tunnels_active gauge',
      `swp_tunnels_active ${this.activeTunnels}`,
      '',
      '# HELP swp_tunnels_total Total CONNECT attempts by outcome',
      '# TYPE swp_tunnels_total counter',
    ];

    for (const [outcome, count] of Object.entries(this.outcomes)) {
      lines.push(`swp_tunnels_total{outcome="${outcome}"} ${count}`);
    }

    lines.push(
      '',
      '# HELP swp_bytes_transferred_total Total tunneled payload bytes',
      '# TYPE swp_bytes_transferred_total counter',
      `swp_bytes_transferred_total{direction="client_to_upstream"} ${this.bytesClientToUpstream}`,
      `swp_bytes_transferred_total{direction="upstream_to_client"} ${this.bytesUpstreamToClient}`,
      '',
      '# HELP swp_dns_lookups_total Total DNS resolutions by result',
      '# TYPE swp_dns_lookups_total counter'
    );

    for (const [result, count] of Object.entries(this.dnsLookups)) {
      lines.push(`swp_dns_lookups_total{result="${result}"} ${count}`);
    }

    lines.push(
      '',
      '# HELP swp_sni_inspections_total Total passive TLS ClientHello SNI checks',
      '# TYPE swp_sni_inspections_total counter'
    );

    for (const [result, count] of Object.entries(this.sniInspections)) {
      lines.push(`swp_sni_inspections_total{result="${result}"} ${count}`);
    }

    const uptimeSec = Math.floor((Date.now() - this.startedAt) / 1000);
    lines.push(
      '',
      '# HELP swp_uptime_seconds Process uptime in seconds',
      '# TYPE swp_uptime_seconds gauge',
      `swp_uptime_seconds ${uptimeSec}`,
      ''
    );

    return lines.join('\n');
  }
}
