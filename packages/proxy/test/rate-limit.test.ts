import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { MAX_TRACKED, createRateLimiter } from "../src/rate-limit.js";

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
    const tracked = () => rl.size();
    for (let i = 0; i < MAX_TRACKED * 3; i++) {
      rl.check(`k${i}`);
      rl.check(`k${i}`);
      clock.advance(1);
      assert.ok(tracked() <= MAX_TRACKED, `tracked ${tracked()} exceeded the bound at key ${i}`);
    }
    assert.equal(tracked(), MAX_TRACKED);
  });

  test("a hot key keeps being limited while a flood of distinct keys churns the map", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 3, now: clock.now });
    rl.check("hot"); rl.check("hot"); rl.check("hot");
    assert.equal(rl.check("hot").allowed, false);
    for (let i = 0; i < MAX_TRACKED * 2; i++) {
      rl.check(`flood${i}`);
      clock.advance(1);
      if (i % 100 === 0) assert.equal(rl.check("hot").allowed, false, `hot key escaped at flood ${i}`);
    }
  });

  test("a fresh key is still admitted and then limited when the map is full", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    for (let i = 0; i < MAX_TRACKED; i++) rl.check(`k${i}`);
    assert.equal(rl.check("newcomer").allowed, true, "a new key is not refused when full");
    assert.equal(rl.check("newcomer").allowed, false, "and is limited on its second request");
  });

  test("the least recently used key is the one evicted", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    for (let i = 0; i < MAX_TRACKED; i++) {
      rl.check(`k${i}`);
      clock.advance(1);
    }
    assert.equal(rl.check("k0").allowed, false, "touching k0 keeps it tracked and limited");
    rl.check("extra");
    assert.equal(rl.check("k0").allowed, false, "k0 was refreshed so it survived the eviction");
    assert.equal(rl.check("k1").allowed, true, "k1 was the oldest, so it was evicted and starts fresh");
  });

  test("idle buckets past the window are dropped even when their stored tokens are low", () => {
    const clock = fakeClock();
    const rl = createRateLimiter({ rpm: 1, now: clock.now });
    for (let i = 0; i < MAX_TRACKED; i++) rl.check(`k${i}`);
    clock.advance(60_000);
    rl.check("fresh");
    assert.equal(rl.size(), 1);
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
