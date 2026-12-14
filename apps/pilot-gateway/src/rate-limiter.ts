export interface RateLimitCheckResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

/**
 * In-memory sliding-window rate limiter for authentication endpoints
 * (protects /api/auth/login and /api/auth/register against password brute-force).
 */
export class SlidingWindowRateLimiter {
  private readonly attempts = new Map<string, number[]>();

  constructor(
    private readonly maxFailures: number = 5,
    private readonly windowMs: number = 15 * 60_000,
  ) {}

  private prune(key: string, nowMs: number): number[] {
    const cutoff = nowMs - this.windowMs;
    const list = (this.attempts.get(key) ?? []).filter((ts) => ts > cutoff);
    if (list.length === 0) {
      this.attempts.delete(key);
    } else {
      this.attempts.set(key, list);
    }
    return list;
  }

  check(key: string, nowMs: number = Date.now()): RateLimitCheckResult {
    const list = this.prune(key, nowMs);
    if (list.length >= this.maxFailures) {
      const oldest = list[0]!;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      return { allowed: false, remaining: 0, retryAfterSeconds };
    }
    return {
      allowed: true,
      remaining: Math.max(0, this.maxFailures - list.length),
      retryAfterSeconds: 0,
    };
  }

  recordFailure(key: string, nowMs: number = Date.now()): RateLimitCheckResult {
    const list = this.prune(key, nowMs);
    list.push(nowMs);
    this.attempts.set(key, list);
    return this.check(key, nowMs);
  }

  reset(key: string): void {
    this.attempts.delete(key);
  }
}
