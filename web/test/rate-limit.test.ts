import assert from "node:assert/strict";
import test from "node:test";
import { createRateLimiter, withApiRateLimit } from "../src/lib/rate-limit.ts";
import { withOktaAuth } from "../src/lib/protected-route.ts";
import { AuthFailure } from "../src/lib/okta-verifier.ts";
import { profileErrorMessage } from "../src/lib/browser-api.ts";

test("allows exactly five requests, rejects the sixth, and resets at the exact window boundary", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 120_000 });
  const limit = createRateLimiter();
  for (let i = 0; i < 5; i++) assert.equal(limit("user").allowed, true);
  assert.equal(limit("user").allowed, false);
  assert.equal(limit("user").retryAfter, 60);
  t.mock.timers.tick(59_999);
  assert.equal(limit("user").allowed, false);
  assert.equal(limit("user").retryAfter, 1);
  t.mock.timers.tick(1);
  const reset = limit("user");
  assert.equal(reset.allowed, true);
  assert.equal(reset.remaining, 4);
});

test("shares the authenticated user's quota across routes but separates users and issuers", async () => {
  const consume = createRateLimiter();
  let calls = 0;
  const handler = async () => { calls++; return Response.json({ ok: true }); };
  const first = withApiRateLimit(handler, consume);
  const second = withApiRateLimit(handler, consume);
  const identity = { issuer: "https://issuer.example", subject: "user" };
  const request = new Request("https://app.example/api/profile", { headers: { "X-User-Email": "forged@example.test" } });
  for (let i = 0; i < 5; i++) await first(request, identity);
  const denied = await second(request, identity);
  assert.equal(denied.status, 429);
  assert.equal(denied.headers.get("X-RateLimit-Limit"), "5");
  assert.equal(denied.headers.get("X-RateLimit-Remaining"), "0");
  assert.match(denied.headers.get("Retry-After") ?? "", /^\d+$/);
  assert.match(await profileErrorMessage(denied), /Rate limit reached/);
  assert.equal(calls, 5);
  assert.equal((await first(request, { ...identity, subject: "other" })).status, 200);
  assert.equal((await first(request, { ...identity, issuer: "https://other.example" })).status, 200);
});

test("does not consume a quota before authentication succeeds and fails explicitly when unavailable", async () => {
  let checks = 0;
  const limited = withApiRateLimit(async () => Response.json({ ok: true }), () => {
    checks++;
    throw new Error("Store unavailable");
  });
  const request = new Request("https://app.example/api/profile");
  const route = withOktaAuth(limited, ["api.read"], async () => { throw new AuthFailure(401, "Invalid token"); });
  assert.equal((await route(request)).status, 401);
  assert.equal(checks, 0);
  assert.equal((await limited(request, { issuer: "https://issuer.example", subject: "user" })).status, 503);
});
