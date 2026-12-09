import { isIPv4, isIPv6 } from "node:net";

export interface RateLimitDecision {
  allowed: boolean;
  retryAfterSec: number;
  reason?: "table-full";
}

export interface RateLimiter {
  check(key: string): RateLimitDecision;
}

export const UNKNOWN_SOURCE_KEY = "unknown";

function parseIPv6(address: string): number[] | undefined {
  let text = address;
  const dot = text.lastIndexOf(".");
  if (dot !== -1) {
    const colon = text.lastIndexOf(":");
    const quad = text.slice(colon + 1);
    if (!isIPv4(quad)) return undefined;
    const [a, b, c, d] = quad.split(".").map(Number) as [number, number, number, number];
    text = `${text.slice(0, colon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return undefined;
  const parse = (part: string): number[] => (part === "" ? [] : part.split(":").map((g) => parseInt(g, 16)));
  const head = parse(halves[0] as string);
  const tail = halves.length === 2 ? parse(halves[1] as string) : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return undefined;
  const groups = [...head, ...new Array<number>(halves.length === 2 ? fill : 0).fill(0), ...tail];
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : undefined;
}

export function rateLimitKey(remoteAddress: string | undefined): string {
  if (!remoteAddress) return UNKNOWN_SOURCE_KEY;
  if (isIPv4(remoteAddress)) return remoteAddress;
  const zoneAt = remoteAddress.indexOf("%");
  if (zoneAt === remoteAddress.length - 1) return UNKNOWN_SOURCE_KEY;
  const address = zoneAt === -1 ? remoteAddress : remoteAddress.slice(0, zoneAt);
  if (!isIPv6(address)) return UNKNOWN_SOURCE_KEY;
  const groups = parseIPv6(address);
  if (!groups) return UNKNOWN_SOURCE_KEY;
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const [hi, lo] = [groups[6] as number, groups[7] as number];
    return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  }
  return `${groups.slice(0, 4).map((g) => g.toString(16)).join(":")}::/64`;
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
          return { allowed: false, retryAfterSec, reason: "table-full" };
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
