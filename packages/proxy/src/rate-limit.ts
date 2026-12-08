export interface RateLimiter {
  check(key: string): { allowed: boolean; retryAfterSec: number };
}

interface Bucket {
  key: string;
  tokens: number;
  last: number;
  older: Bucket | undefined;
  newer: Bucket | undefined;
}

const WINDOW_MS = 60_000;
export const MAX_TRACKED = 10_000;

export function createRateLimiter(opts: {
  rpm: number;
  now: () => number;
}): RateLimiter & { size(): number } {
  const { rpm } = opts;
  if (!Number.isFinite(rpm) || rpm <= 0) {
    throw new Error(`rate limiter rpm must be a positive finite number, got ${rpm}`);
  }
  const capacity = rpm;
  const refillPerMs = rpm / WINDOW_MS;
  const buckets = new Map<string, Bucket>();
  let oldest: Bucket | undefined;
  let newest: Bucket | undefined;
  let clock = Number.NEGATIVE_INFINITY;

  function tick(): number {
    const t = opts.now();
    if (t > clock) clock = t;
    return clock;
  }

  function unlink(b: Bucket): void {
    if (b.older) b.older.newer = b.newer;
    else oldest = b.newer;
    if (b.newer) b.newer.older = b.older;
    else newest = b.older;
    b.older = undefined;
    b.newer = undefined;
  }

  function append(b: Bucket): void {
    b.older = newest;
    b.newer = undefined;
    if (newest) newest.newer = b;
    else oldest = b;
    newest = b;
  }

  function dropIdle(t: number): void {
    while (oldest && t - oldest.last >= WINDOW_MS) {
      buckets.delete(oldest.key);
      unlink(oldest);
    }
  }

  return {
    size: () => buckets.size,
    check(key: string) {
      const t = tick();
      let b = buckets.get(key);
      if (b) {
        unlink(b);
        const elapsed = t - b.last;
        b.tokens = elapsed >= WINDOW_MS ? capacity : Math.min(capacity, b.tokens + elapsed * refillPerMs);
        b.last = t;
      } else {
        if (buckets.size >= MAX_TRACKED) dropIdle(t);
        if (buckets.size >= MAX_TRACKED) {
          const retryAfterSec = Math.max(1, Math.ceil((WINDOW_MS - (t - (oldest as Bucket).last)) / 1000));
          return { allowed: false, retryAfterSec };
        }
        b = { key, tokens: capacity, last: t, older: undefined, newer: undefined };
        buckets.set(key, b);
      }
      append(b);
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
