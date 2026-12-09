import assert from "node:assert/strict";
import { afterEach, describe, mock, test } from "node:test";
import { MAX_TRACKED, createRateLimiter, rateLimitKey, type RateLimiter } from "../src/rate-limit.js";
import { resolveRateLimiter } from "../src/index.js";

/** A mutable fake clock in milliseconds. */
function fakeClock(start = 0) {
  let t = start;
  return { now: () => t, advance: (ms: number) => { t += ms; } };
}

describe("createRateLimiter (token bucket)", () => {
  test("allows up to rpm requests in a window, then 429s", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 3, now: clock.now });
    assert.equal(rl.check("a").allowed, true);
    assert.equal(rl.check("a").allowed, true);
    assert.equal(rl.check("a").allowed, true);
    const denied = rl.check("a");
    assert.equal(denied.allowed, false);
    assert.ok(denied.retryAfterSec >= 1, "Retry-After is a positive number of seconds");
  });

  test("refills over time — after the window, requests are allowed again", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 2, now: clock.now });
    rl.check("a"); rl.check("a");
    assert.equal(rl.check("a").allowed, false);
    clock.advance(60_000); // one full minute → bucket refilled
    assert.equal(rl.check("a").allowed, true);
  });

  test("partial refill grants proportional tokens", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 60, now: clock.now }); // 1 token/sec
    for (let i = 0; i < 60; i++) rl.check("a");
    assert.equal(rl.check("a").allowed, false);
    clock.advance(1_000); // 1 second → ~1 token back
    assert.equal(rl.check("a").allowed, true);
    assert.equal(rl.check("a").allowed, false);
  });

  test("distinct keys have independent buckets", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    assert.equal(rl.check("a").allowed, true);
    assert.equal(rl.check("a").allowed, false);
    assert.equal(rl.check("b").allowed, true, "key b is unaffected by key a");
  });

  test("rejects a non-positive rpm at construction", () => {
    const clock = fakeClock();
    assert.throws(() => createRateLimiter({ rpm: 0, now: clock.now }), /positive finite/);
    assert.throws(() => createRateLimiter({ rpm: -1, now: clock.now }), /positive finite/);
  });

  test("a sustained active-key flood never grows tracked keys past MAX_TRACKED", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 2, now: clock.now });
    for (let i = 0; i < MAX_TRACKED * 3; i++) {
      rl.check(`k${i}`);
      clock.advance(1);
      assert.ok(rl.size() <= MAX_TRACKED, `tracked ${rl.size()} exceeded the bound at key ${i}`);
    }
    assert.equal(rl.size(), MAX_TRACKED);
  });

  test("an untracked key is refused with a positive Retry-After while the map is full of live buckets", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    for (let i = 0; i < MAX_TRACKED; i++) {
      rl.check(`k${i}`);
      clock.advance(1);
    }
    const refused = rl.check("newcomer");
    assert.equal(refused.allowed, false);
    assert.ok(refused.retryAfterSec >= 1 && refused.retryAfterSec <= 60);
    assert.equal(rl.size(), MAX_TRACKED, "the refused key is not tracked");
  });

  test("an exhausted key never regains a burst because other keys flooded the map", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    assert.equal(rl.check("victim").allowed, true);
    assert.equal(rl.check("victim").allowed, false);
    for (let i = 0; i < MAX_TRACKED * 2; i++) {
      rl.check(`flood${i}`);
      clock.advance(1);
    }
    assert.equal(rl.check("victim").allowed, false, "flooding did not reset the victim's bucket");
  });

  test("a hot key keeps being limited while distinct keys flood", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 3, now: clock.now });
    rl.check("hot"); rl.check("hot"); rl.check("hot");
    for (let i = 0; i < MAX_TRACKED * 2; i++) {
      rl.check(`flood${i}`);
      clock.advance(1);
      if (i % 100 === 0) assert.equal(rl.check("hot").allowed, false, `hot key escaped at flood ${i}`);
    }
  });

  test("buckets idle for a full window are reclaimed, so new keys are admitted again", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    for (let i = 0; i < MAX_TRACKED; i++) rl.check(`k${i}`);
    assert.equal(rl.check("blocked").allowed, false);
    clock.advance(60_000);
    assert.equal(rl.check("fresh").allowed, true);
    assert.equal(rl.size(), 1);
  });

  test("a clock that rolls back and recovers does not credit the same interval twice", () => {
    const clock = fakeClock(10_000);
    const rl = createRateLimiter({ rpm: 60, now: clock.now });
    for (let i = 0; i < 60; i++) rl.check("a");
    assert.equal(rl.check("a").allowed, false);
    clock.advance(-1_000);
    assert.equal(rl.check("a").allowed, false);
    clock.advance(1_000);
    assert.equal(rl.check("a").allowed, false, "returning to the earlier time earns no token");
  });

  test("a clock rollback after idle buckets were reclaimed cannot earn a second burst", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 60, now: clock.now });
    for (let i = 0; i < 60; i++) rl.check("a");
    for (let i = 0; i < MAX_TRACKED; i++) rl.check(`k${i}`);
    clock.advance(60_000);
    assert.equal(rl.check("trigger").allowed, true);
    clock.advance(-30_000);
    for (let i = 0; i < 60; i++) assert.equal(rl.check("a").allowed, true, `reclaimed bucket request ${i}`);
    assert.equal(rl.check("a").allowed, false);
    clock.advance(30_000);
    assert.equal(rl.check("a").allowed, false, "the rolled-back interval is not credited again");
  });

  test("a refused newcomer's Retry-After is the time until the oldest bucket goes idle", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    for (let i = 0; i < MAX_TRACKED; i++) rl.check(`k${i}`);
    clock.advance(15_000);
    assert.deepEqual(rl.check("newcomer"), { allowed: false, retryAfterSec: 45, reason: "table-full" });
    clock.advance(44_500);
    assert.deepEqual(rl.check("newcomer"), { allowed: false, retryAfterSec: 1, reason: "table-full" });
    clock.advance(500);
    assert.equal(rl.check("newcomer").allowed, true);
  });

  test("a bucket reclaimed after a full window allows exactly rpm requests, as a retained one does", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 59, now: clock.now });
    for (let i = 0; i < 59; i++) rl.check("a");
    assert.equal(rl.check("a").allowed, false);
    clock.advance(60_000);
    let allowed = 0;
    while (rl.check("a").allowed) allowed++;
    assert.equal(allowed, 59);
  });

  test("a refreshed bucket survives a sweep that reclaims the expired ones", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 60, now: clock.now });
    for (let i = 0; i < 60; i++) rl.check("old");
    for (let i = 0; i < MAX_TRACKED - 1; i++) rl.check(`k${i}`);
    clock.advance(59_900);
    assert.equal(rl.check("old").allowed, true);
    clock.advance(100);
    assert.equal(rl.check("newcomer").allowed, true);
    assert.equal(rl.size(), 2);
    let allowed = 0;
    while (rl.check("old").allowed) allowed++;
    assert.ok(allowed >= 58 && allowed <= 59, `old kept its balance, got ${allowed} more requests`);
  });

  test("a full table refuses newcomers with the table-full reason; a per-key denial carries none", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    rl.check("a");
    assert.equal(rl.check("a").reason, undefined);
    for (let i = 0; i < MAX_TRACKED; i++) rl.check(`k${i}`);
    const refused = rl.check("newcomer");
    assert.equal(refused.allowed, false);
    assert.equal(refused.reason, "table-full");
  });

  test("a backward clock never subtracts tokens (NTP safety)", () => {
    const clock = fakeClock(10_000);
    const rl = createRateLimiter({ rpm: 2, now: clock.now });
    assert.equal(rl.check("a").allowed, true);
    clock.advance(-5_000); // clock jumps backward
    assert.equal(rl.check("a").allowed, true); // still has the 2nd token; no negative refill
    assert.equal(rl.check("a").allowed, false); // bucket now empty, not over-refilled
  });
});

describe("rateLimitKey (client address normalization)", () => {
  test("IPv4 addresses are kept exactly", () => {
    assert.equal(rateLimitKey("203.0.113.7"), "203.0.113.7");
  });

  test("IPv4-mapped IPv6 collapses to the IPv4 address, dotted and hex", () => {
    assert.equal(rateLimitKey("::ffff:1.2.3.4"), "1.2.3.4");
    assert.equal(rateLimitKey("::FFFF:102:304"), "1.2.3.4");
    assert.equal(rateLimitKey("::ffff:7f00:1"), "127.0.0.1");
    assert.equal(rateLimitKey("0:0:0:0:0:ffff:7f00:1"), "127.0.0.1");
  });

  test("distinct IPv4 clients never share a key through the mapped form", () => {
    assert.notEqual(rateLimitKey("::ffff:1.2.3.4"), rateLimitKey("::ffff:1.2.3.5"));
    assert.notEqual(rateLimitKey("::ffff:7f00:1"), rateLimitKey("::ffff:7f00:2"));
  });

  test("native IPv6 is masked to its /64 across compressed, full, uppercase and zone forms", () => {
    const key = rateLimitKey("2001:db8:1:2::1");
    assert.equal(key, "2001:db8:1:2::/64");
    assert.equal(rateLimitKey("2001:0db8:0001:0002:aaaa:bbbb:cccc:dddd"), key);
    assert.equal(rateLimitKey("2001:DB8:1:2:ffff:ffff:ffff:ffff"), key);
    assert.equal(rateLimitKey("2001:db8:1:2::ffff"), key);
    assert.equal(rateLimitKey("fe80::1%eth0"), "fe80:0:0:0::/64");
    assert.equal(rateLimitKey("fe80::2%eth0"), rateLimitKey("fe80::1%wlan0"));
  });

  test("distinct /64 prefixes stay separate", () => {
    assert.notEqual(rateLimitKey("2001:db8:1:2::1"), rateLimitKey("2001:db8:1:3::1"));
    assert.notEqual(rateLimitKey("2001:db8:1:2::1"), rateLimitKey("2001:db8:2:2::1"));
  });

  test("loopback and unspecified IPv6 normalize deterministically", () => {
    assert.equal(rateLimitKey("::1"), "0:0:0:0::/64");
    assert.equal(rateLimitKey("::"), "0:0:0:0::/64");
  });

  test("missing, empty and malformed addresses share the fixed fallback key", () => {
    for (const bad of [undefined, "", "not-an-ip", "1.2.3", "2001:db8::1::2", "2001:db8:::1", "::ffff:1.2.3.999", "%eth0", "203.0.113.7%eth0", "fe80::1%", "::1%"]) {
      assert.equal(rateLimitKey(bad), "unknown", String(bad));
    }
  });

  test("one /64 minting many addresses occupies a single bucket", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 2, now: clock.now });
    for (let i = 0; i < 50; i++) rl.check(rateLimitKey(`2001:db8:1:2:${i.toString(16)}::1`));
    assert.equal(rl.size(), 1);
  });

  test("hosts in one /64 share a budget while a neighbouring /64 and an IPv4 client do not", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    assert.equal(rl.check(rateLimitKey("2001:db8:1:2::1")).allowed, true);
    assert.equal(rl.check(rateLimitKey("2001:db8:1:2:9::9")).allowed, false);
    assert.equal(rl.check(rateLimitKey("2001:db8:1:3::1")).allowed, true);
    assert.equal(rl.check(rateLimitKey("::ffff:1.2.3.4")).allowed, true);
    assert.equal(rl.check(rateLimitKey("::ffff:1.2.3.5")).allowed, true);
  });
});

describe("resolveRateLimiter (monotonic clock)", () => {
  const saved = process.env.SENTINEL_RATE_LIMIT_RPM;
  afterEach(() => {
    mock.restoreAll();
    if (saved === undefined) delete process.env.SENTINEL_RATE_LIMIT_RPM;
    else process.env.SENTINEL_RATE_LIMIT_RPM = saved;
  });

  test("wall-clock steps do not refill a bucket; performance.now drives refill", () => {
    process.env.SENTINEL_RATE_LIMIT_RPM = "60";
    let mono = 1_000;
    mock.method(performance, "now", () => mono);
    let wall = 1_700_000_000_000;
    mock.method(Date, "now", () => wall);
    const rl = resolveRateLimiter() as RateLimiter;
    for (let i = 0; i < 60; i++) assert.equal(rl.check("a").allowed, true);
    assert.equal(rl.check("a").allowed, false);
    wall += 3_600_000;
    assert.equal(rl.check("a").allowed, false, "a forward wall-clock step earns no tokens");
    wall -= 7_200_000;
    mono += 1_000;
    assert.equal(rl.check("a").allowed, true, "a backward wall-clock step does not pause refill");
  });
});
