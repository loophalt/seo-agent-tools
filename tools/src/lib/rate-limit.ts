// In-memory per-client rate limiting for the seo-check API route.
//
// Two properties matter here (issue #258):
//  1. The throttle key must not be client-spoofable. The first
//     X-Forwarded-For value is whatever the client sent unless a trusted
//     proxy overwrote it, so rotating that header used to bypass the limit.
//  2. The hits map must stay bounded. It used to keep every IP it had ever
//     seen for the life of the instance.

export interface RateLimiter {
  /** Record a hit for `key`; returns true when the hit exceeds the limit. */
  check(key: string, now?: number): boolean;
  /** Number of keys currently tracked (exposed for tests/monitoring). */
  size(): number;
}

export function createRateLimiter(options: {
  windowMs: number;
  maxHits: number;
  /** Hard cap on tracked keys; oldest keys are evicted beyond this. */
  maxKeys?: number;
}): RateLimiter {
  const { windowMs, maxHits } = options;
  const maxKeys = options.maxKeys ?? 10_000;
  const hits = new Map<string, number[]>();
  let lastSweep = 0;

  // Drop keys whose hits have all aged out of the window. Runs at most once
  // per window so a check stays O(1) amortised instead of scanning the map
  // on every request.
  function sweep(now: number) {
    lastSweep = now;
    for (const [key, list] of hits) {
      if (list.every((t) => now - t >= windowMs)) hits.delete(key);
    }
  }

  return {
    check(key, now = Date.now()) {
      if (now - lastSweep >= windowMs) sweep(now);
      const list = (hits.get(key) ?? []).filter((t) => now - t < windowMs);
      if (list.length >= maxHits) {
        // Over the limit: do not record the hit, so hammering the endpoint
        // cannot keep extending its own lockout window.
        hits.delete(key);
        hits.set(key, list);
        return true;
      }
      list.push(now);
      // Re-insert so Map order tracks recency for the cap eviction below.
      hits.delete(key);
      hits.set(key, list);
      // Bound memory even inside one window: a flood of distinct keys evicts
      // the least-recently-seen ones instead of growing without limit.
      while (hits.size > maxKeys) {
        const oldest = hits.keys().next().value;
        if (oldest === undefined) break;
        hits.delete(oldest);
      }
      return false;
    },
    size() {
      return hits.size;
    },
  };
}

/**
 * Resolve the client IP to throttle on, without trusting spoofable headers.
 *
 * - `x-vercel-forwarded-for` is set (and overwritten) by the Vercel platform,
 *   so its first value is the real client IP there.
 * - Otherwise forwarding headers are honoured only when the deployment says
 *   it sits behind trusted proxies: set SEO_TRUST_PROXY_HOPS to the number of
 *   proxies that append to X-Forwarded-For. The client is then the entry
 *   `hops` from the end of the chain — anything earlier in the chain may have
 *   been supplied by the client itself. `x-real-ip` (set by the nearest
 *   proxy) is the fallback in that mode.
 * - With neither, every request shares the "unknown" bucket rather than
 *   trusting a header any client can forge.
 */
export function clientIp(
  headers: { get(name: string): string | null },
  env: Record<string, string | undefined> = process.env,
): string {
  const platform = headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim();
  if (platform) return platform;

  const rawHops = (env.SEO_TRUST_PROXY_HOPS ?? "").trim();
  const hops = /^\d+$/.test(rawHops) ? Number.parseInt(rawHops, 10) : 0;
  if (hops > 0) {
    const chain = (headers.get("x-forwarded-for") ?? "")
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
    if (chain.length > 0) return chain[Math.max(0, chain.length - hops)];
    const realIp = headers.get("x-real-ip")?.trim();
    if (realIp) return realIp;
  }
  return "unknown";
}
