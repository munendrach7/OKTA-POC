import { createHash } from "node:crypto";
import type { VerifiedIdentity } from "./okta-verifier.ts";

const limit = 5;
const windowMs = 60_000;
const maxKeys = 10_000;

export function createRateLimiter() {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  let nextCleanup = 0;
  return (key: string) => {
    const now = Date.now();
    if (now >= nextCleanup) {
      for (const [id, bucket] of buckets) if (bucket.resetAt <= now) buckets.delete(id);
      nextCleanup = now + windowMs;
    }
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      if (!bucket && buckets.size >= maxKeys) throw new Error("Rate limiter capacity exhausted");
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }
    const allowed = bucket.count < limit;
    if (allowed) bucket.count++;
    return {
      allowed, limit, remaining: Math.max(0, limit - bucket.count),
      resetAt: Math.ceil(bucket.resetAt / 1000),
      retryAfter: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
    };
  };
}

const processState = globalThis as typeof globalThis & { identityLabApiRateLimiter?: ReturnType<typeof createRateLimiter> };
const consume = processState.identityLabApiRateLimiter ??= createRateLimiter();

export function withApiRateLimit<T extends VerifiedIdentity>(
  handler: (request: Request, identity: T) => Promise<Response>,
  limiter = consume,
) {
  return async (request: Request, identity: T): Promise<Response> => {
    // Only verified identity enters this limiter; never trust client identity headers.
    const key = createHash("sha256").update(JSON.stringify([identity.issuer, identity.subject])).digest("hex");
    let quota: ReturnType<typeof consume>;
    try {
      quota = limiter(key);
    } catch {
      console.error("API rate limiter unavailable");
      return Response.json({ error: "Rate limiter unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
    }
    const headers = {
      "Cache-Control": "no-store",
      "X-RateLimit-Limit": String(quota.limit),
      "X-RateLimit-Remaining": String(quota.remaining),
      "X-RateLimit-Reset": String(quota.resetAt),
    };
    if (!quota.allowed) {
      console.warn("Authenticated API request rate limited");
      return Response.json({ error: "Too many requests. Please wait before trying again." }, {
        status: 429, headers: { ...headers, "Retry-After": String(quota.retryAfter) },
      });
    }
    const response = await handler(request, identity);
    for (const [name, value] of Object.entries(headers)) response.headers.set(name, value);
    return response;
  };
}
