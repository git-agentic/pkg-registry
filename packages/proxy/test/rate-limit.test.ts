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
    assert.deepEqual(rl.check("newcomer"), { allowed: false, retryAfterSec: 45 });
    clock.advance(44_500);
    assert.deepEqual(rl.check("newcomer"), { allowed: false, retryAfterSec: 1 });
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
    assert.ok(allowed <= 59, `old kept its balance, got ${allowed} more requests`);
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
