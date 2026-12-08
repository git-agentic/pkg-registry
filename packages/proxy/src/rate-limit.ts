export interface RateLimiter {
  check(key: string): { allowed: boolean; retryAfterSec: number };
  size(): number;
}

interface Bucket {
  tokens: number;
  last: number;
}

const WINDOW_MS = 60_000;
export const MAX_TRACKED = 10_000;

export function createRateLimiter(opts: { rpm: number; now: () => number }): RateLimiter {
  const { rpm, now } = opts;
  if (!Number.isFinite(rpm) || rpm <= 0) {
    throw new Error(`rate limiter rpm must be a positive finite number, got ${rpm}`);
  }
  const capacity = rpm;
  const refillPerMs = rpm / WINDOW_MS;
  const buckets = new Map<string, Bucket>();

  function dropIdle(t: number): void {
    for (const [k, b] of buckets) {
      if (t - b.last < WINDOW_MS) return;
      buckets.delete(k);
    }
  }

  function untrackedRetryAfterSec(t: number): number {
    const oldest = buckets.values().next().value as Bucket;
    return Math.max(1, Math.ceil((WINDOW_MS - (t - oldest.last)) / 1000));
  }

  return {
    size: () => buckets.size,
    check(key: string) {
      const t = now();
      let b = buckets.get(key);
      if (b) {
        buckets.delete(key);
        b.tokens = Math.min(capacity, b.tokens + Math.max(0, t - b.last) * refillPerMs);
        b.last = Math.max(b.last, t);
      } else {
        if (buckets.size >= MAX_TRACKED) dropIdle(t);
        if (buckets.size >= MAX_TRACKED) {
          return { allowed: false, retryAfterSec: untrackedRetryAfterSec(t) };
        }
        b = { tokens: capacity, last: t };
      }
      buckets.set(key, b);
      if (b.tokens >= 1) {
        b.tokens -= 1;
        return { allowed: true, retryAfterSec: 0 };
      }
      const needed = 1 - b.tokens;
      const retryAfterSec = Math.max(1, Math.ceil(needed / refillPerMs / 1000));
      return { allowed: false, retryAfterSec };
    },
  };
}
