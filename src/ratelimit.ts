export interface RateLimiterOptions {
  maxGlobalConns: number;
  maxConnsPerClient: number;
  maxConnsPerIp: number; // 0 disables per-destination cap
  rateLimitPerMin: number; // 0 disables request rate limit
  rateLimitBurst: number;
  now?: () => number;
}

export type AcquireResult =
  | { allowed: true; release: () => void }
  | { allowed: false; status: 429 | 503; reason: string; retryAfterSec?: number };

interface Bucket {
  tokens: number;
  lastRefillMs: number;
}

/**
 * Layered connection and request rate limiter:
 *  1. Per-client token bucket (protects against connection storms)
 *  2. Global active tunnel cap (protects OS file descriptors)
 *  3. Per-client active concurrency cap
 *  4. Optional per-destination IP concurrency cap
 *
 * Every acquired lease returns an idempotent `release()` function so double-close
 * events can never corrupt active counts.
 */
export class RateLimiter {
  private activeGlobal = 0;
  private readonly clientConns = new Map<string, number>();
  private readonly targetConns = new Map<string, number>();
  private readonly buckets = new Map<string, Bucket>();
  private readonly now: () => number;
  private readonly maxBuckets = 10_000;

  constructor(private readonly opts: RateLimiterOptions) {
    this.now = opts.now ?? (() => Date.now());
  }

  tryAcquire(clientIp: string, targetIp: string): AcquireResult {
    // 1. Per-client request rate limit (token bucket)
    if (this.opts.rateLimitPerMin > 0) {
      const check = this.consumeToken(clientIp);
      if (!check.allowed) {
        return {
          allowed: false,
          status: 429,
          reason: 'client_rate_limit',
          retryAfterSec: check.retryAfterSec,
        };
      }
    }

    // 2. Global concurrency cap
    if (this.activeGlobal >= this.opts.maxGlobalConns) {
      return { allowed: false, status: 503, reason: 'global_conn_limit' };
    }

    // 3. Per-client concurrency cap
    const clientCur = this.clientConns.get(clientIp) ?? 0;
    if (clientCur >= this.opts.maxConnsPerClient) {
      return { allowed: false, status: 429, reason: 'client_conn_limit' };
    }

    // 4. Optional per-destination IP concurrency cap
    const targetCur = this.targetConns.get(targetIp) ?? 0;
    if (this.opts.maxConnsPerIp > 0 && targetCur >= this.opts.maxConnsPerIp) {
      return { allowed: false, status: 429, reason: 'target_conn_limit' };
    }

    // Commit increments atomically
    this.activeGlobal += 1;
    this.clientConns.set(clientIp, clientCur + 1);
    if (this.opts.maxConnsPerIp > 0) {
      this.targetConns.set(targetIp, targetCur + 1);
    }

    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;

      this.activeGlobal = Math.max(0, this.activeGlobal - 1);

      const cc = (this.clientConns.get(clientIp) ?? 1) - 1;
      if (cc <= 0) this.clientConns.delete(clientIp);
      else this.clientConns.set(clientIp, cc);

      if (this.opts.maxConnsPerIp > 0) {
        const tc = (this.targetConns.get(targetIp) ?? 1) - 1;
        if (tc <= 0) this.targetConns.delete(targetIp);
        else this.targetConns.set(targetIp, tc);
      }
    };

    return { allowed: true, release };
  }

  private consumeToken(clientIp: string): { allowed: boolean; retryAfterSec?: number } {
    const nowMs = this.now();
    const ratePerMs = this.opts.rateLimitPerMin / 60_000;
    const capacity = this.opts.rateLimitBurst;

    let bucket = this.buckets.get(clientIp);
    if (!bucket) {
      if (this.buckets.size >= this.maxBuckets) {
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) this.buckets.delete(oldestKey);
      }
      bucket = { tokens: capacity, lastRefillMs: nowMs };
      this.buckets.set(clientIp, bucket);
    } else {
      this.buckets.delete(clientIp);
      this.buckets.set(clientIp, bucket);
      const elapsed = Math.max(0, nowMs - bucket.lastRefillMs);
      bucket.tokens = Math.min(capacity, bucket.tokens + elapsed * ratePerMs);
      bucket.lastRefillMs = nowMs;
    }

    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true };
    }

    const deficit = 1 - bucket.tokens;
    const retryAfterSec = Math.max(1, Math.ceil(deficit / (ratePerMs * 1000)));
    return { allowed: false, retryAfterSec };
  }

  getStats(): { activeGlobal: number; activeClients: number; activeTargets: number } {
    return {
      activeGlobal: this.activeGlobal,
      activeClients: this.clientConns.size,
      activeTargets: this.targetConns.size,
    };
  }
}
