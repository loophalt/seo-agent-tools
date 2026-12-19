import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { clientIp, createRateLimiter } from "./rate-limit";

function headers(map: Record<string, string>) {
  return { get: (name: string) => map[name.toLowerCase()] ?? null };
}

describe("clientIp (issue #258)", () => {
  it("ignores a client-supplied X-Forwarded-For by default", () => {
    // Rotating the header must not mint a fresh throttle bucket each time.
    for (const spoofed of ["1.2.3.4", "5.6.7.8", "9.10.11.12"]) {
      assert.equal(clientIp(headers({ "x-forwarded-for": spoofed }), {}), "unknown");
    }
    assert.equal(clientIp(headers({ "x-real-ip": "1.2.3.4" }), {}), "unknown");
  });

  it("uses the platform-set Vercel header", () => {
    assert.equal(
      clientIp(headers({ "x-vercel-forwarded-for": "203.0.113.7, 10.0.0.1" }), {}),
      "203.0.113.7",
    );
  });

  it("behind one trusted proxy, takes the entry the proxy appended, not the spoofed first value", () => {
    const env = { SEO_TRUST_PROXY_HOPS: "1" };
    assert.equal(
      clientIp(headers({ "x-forwarded-for": "1.2.3.4, 203.0.113.7" }), env),
      "203.0.113.7",
    );
    // Proxy overwrote the header instead of appending: single entry is the client.
    assert.equal(clientIp(headers({ "x-forwarded-for": "203.0.113.7" }), env), "203.0.113.7");
    // No XFF: fall back to the proxy-set x-real-ip.
    assert.equal(clientIp(headers({ "x-real-ip": "203.0.113.7" }), env), "203.0.113.7");
  });

  it("behind two trusted proxies, skips both appended entries", () => {
    assert.equal(
      clientIp(
        headers({ "x-forwarded-for": "1.2.3.4, 203.0.113.7, 10.0.0.1" }),
        { SEO_TRUST_PROXY_HOPS: "2" },
      ),
      "203.0.113.7",
    );
  });

  it("treats a malformed hop count as no trusted proxy", () => {
    for (const value of ["", "abc", "0", "-1", "1.5"]) {
      assert.equal(
        clientIp(headers({ "x-forwarded-for": "1.2.3.4" }), { SEO_TRUST_PROXY_HOPS: value }),
        "unknown",
      );
    }
  });
});

describe("createRateLimiter (issue #258)", () => {
  it("allows maxHits per window, then throttles, then recovers", () => {
    const limiter = createRateLimiter({ windowMs: 60_000, maxHits: 3 });
    assert.equal(limiter.check("a", 0), false);
    assert.equal(limiter.check("a", 1_000), false);
    assert.equal(limiter.check("a", 2_000), false);
    assert.equal(limiter.check("a", 3_000), true);
    // Throttled hits are not recorded, so the window slides from allowed hits.
    assert.equal(limiter.check("a", 59_000), true);
    assert.equal(limiter.check("a", 60_001), false);
    // Other keys are unaffected.
    assert.equal(limiter.check("b", 3_000), false);
  });

  it("evicts keys whose hits have expired instead of growing forever", () => {
    const limiter = createRateLimiter({ windowMs: 60_000, maxHits: 30 });
    for (let i = 0; i < 100; i++) limiter.check(`ip-${i}`, 0);
    assert.equal(limiter.size(), 100);
    // Next window: the periodic sweep drops every stale key.
    limiter.check("fresh", 60_001);
    assert.equal(limiter.size(), 1);
  });

  it("caps tracked keys within a single window, evicting least-recently-seen", () => {
    const limiter = createRateLimiter({ windowMs: 60_000, maxHits: 1, maxKeys: 3 });
    limiter.check("a", 0);
    limiter.check("b", 0);
    limiter.check("c", 0);
    limiter.check("a", 1); // refresh a's recency (and throttle it: maxHits 1)
    limiter.check("d", 2); // evicts b, the least-recently-seen
    assert.equal(limiter.size(), 3);
    // b was evicted, so it starts over; a kept its history and stays throttled.
    assert.equal(limiter.check("b", 3), false);
    assert.equal(limiter.check("a", 3), true);
  });
});
