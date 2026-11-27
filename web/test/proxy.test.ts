import assert from "node:assert/strict";
import test, { after, before, mock } from "node:test";
import { NextRequest } from "next/server.js";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { proxy } from "../src/proxy.ts";
import { withOktaAuth } from "../src/lib/protected-route.ts";

const policy = {
  issuer: "https://proxy-issuer.example/oauth2/default",
  audience: "api://proxy-test",
  clientId: "proxy-test-client",
};
const environment = {
  OKTA_ISSUER: policy.issuer,
  OKTA_AUDIENCE: policy.audience,
  OKTA_CLIENT_ID: policy.clientId,
  OKTA_FUNCTION_ISSUER: "https://proxy-issuer.example/oauth2/function",
  OKTA_FUNCTION_AUDIENCE: "okta-function-client",
};
const previousEnvironment = Object.fromEntries(
  Object.keys(environment).map((key) => [key, process.env[key]]),
);
const keys = await generateKeyPair("RS256");
const publicKey = await exportJWK(keys.publicKey);
let keyRequests = 0;

before(() => {
  Object.assign(process.env, environment);
  mock.method(globalThis, "fetch", async (input: string | URL | Request) => {
    if (String(input) === `${policy.issuer}/.well-known/openid-configuration`) {
      return Response.json({ issuer: policy.issuer, jwks_uri: `${policy.issuer}/v1/keys` });
    }
    assert.equal(String(input), `${policy.issuer}/v1/keys`);
    keyRequests++;
    return Response.json({ keys: [{ ...publicKey, kid: "proxy-key", alg: "RS256" }] });
  });
});
after(() => {
  mock.restoreAll();
  for (const [key, value] of Object.entries(previousEnvironment)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

async function token(overrides: Record<string, unknown> = {}, key = keys.privateKey) {
  return new SignJWT({
    iss: policy.issuer, aud: policy.audience, sub: "proxy-user",
    cid: policy.clientId, scp: ["api.read"],
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300, ...overrides,
  }).setProtectedHeader({ alg: "RS256", kid: "proxy-key" }).sign(key);
}
function request(path: string, authorization?: string) {
  return new NextRequest(`https://app.example${path}`, {
    headers: authorization ? { Authorization: authorization } : {},
  });
}

test("public health and configuration bypass authentication and key lookups", async () => {
  for (const path of ["/api/health", "/api/config?test=1", "/api/okta-function/config"]) {
    const response = await proxy(request(path));
    assert.equal(response.headers.get("x-middleware-next"), "1");
  }
  assert.equal(keyRequests, 0);
});

test("HTML responses use unique CSP nonces and exact auth endpoints retain their own CSRF boundary", async () => {
  const first = await proxy(new NextRequest("https://app.example/", { headers: { "x-nonce": "attacker-controlled" } }));
  const second = await proxy(request("/login/callback"));
  const policy = first.headers.get("content-security-policy")!;
  assert.match(policy, /script-src 'self' 'nonce-[^']+' 'strict-dynamic'/);
  assert.doesNotMatch(policy, /attacker-controlled|'unsafe-inline'|'unsafe-eval'/);
  assert.match(policy, /object-src 'none'/);
  assert.match(policy, /frame-ancestors 'none'/);
  assert.notEqual(policy.match(/'nonce-([^']+)'/)?.[1], second.headers.get("content-security-policy")?.match(/'nonce-([^']+)'/)?.[1]);
  assert.equal(first.headers.get("referrer-policy"), "no-referrer");
  assert.match(second.headers.get("content-security-policy")!, /frame-ancestors 'self'/);
  assert.equal(second.headers.get("x-frame-options"), "SAMEORIGIN");
  for (const path of ["/api/auth/csrf", "/api/auth/login", "/api/auth/callback", "/api/auth/refresh", "/api/auth/logout"]) {
    assert.equal((await proxy(request(path))).headers.get("x-middleware-next"), "1");
  }
  assert.equal((await proxy(request("/api/auth/future"))).status, 401);
});

test("protected and future API routes reject missing or malformed bearer tokens", async () => {
  for (const path of ["/api/profile", "/api/future/private", "/api/health/private", "/api/okta-function/config/private", "/api/okta-function/profile/private"]) {
    for (const authorization of [undefined, "Basic abc", "Bearer invalid"]) {
      const response = await proxy(request(path, authorization));
      assert.equal(response.status, 401);
      assert.equal(response.headers.get("x-middleware-next"), null);
      assert.match(response.headers.get("WWW-Authenticate") ?? "", /invalid_token/);
    }
  }
});

test("proxy cryptographically rejects forged, expired, wrong-audience and ID tokens", async () => {
  const rogue = await generateKeyPair("RS256");
  const tokens = [
    await token({}, rogue.privateKey),
    await token({ exp: 1 }),
    await token({ aud: "another-api" }),
    await token({ aud: policy.clientId, cid: undefined, scp: undefined }),
  ];
  for (const value of tokens) {
    const response = await proxy(request("/api/profile", `Bearer ${value}`));
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("x-middleware-next"), null);
  }
});

test("proxy authenticates while the route retains its own scope enforcement", async () => {
  const readRequest = request("/api/profile", `Bearer ${await token()}`);
  assert.equal((await proxy(readRequest)).headers.get("x-middleware-next"), "1");
  const otherRequest = request("/api/profile", `Bearer ${await token({ scp: ["other.read"] })}`);
  assert.equal((await proxy(otherRequest)).headers.get("x-middleware-next"), "1");
  let handlerCalls = 0;
  const protectedRoute = withOktaAuth(async () => {
    handlerCalls++;
    return Response.json({ allowed: true });
  });

  assert.equal((await protectedRoute(otherRequest)).status, 403);
  assert.equal(handlerCalls, 0);
  assert.equal((await protectedRoute(readRequest)).status, 200);
  assert.equal(handlerCalls, 1);
});

test("only the exact Okta relay bypasses BFF token validation; Entra-backed APIs stay protected", async () => {
  const requestsBefore = keyRequests;
  for (const authorization of [undefined, "Bearer invalid", `Bearer ${await token({ exp: 1 })}`]) {
    const response = await proxy(request("/api/okta-function/profile", authorization));
    assert.equal(response.headers.get("x-middleware-next"), "1");
  }
  assert.equal(keyRequests, requestsBefore);
  const original = `Bearer ${await token()}`;
  const second = `Bearer ${await token({
    iss: environment.OKTA_FUNCTION_ISSUER, aud: environment.OKTA_FUNCTION_AUDIENCE, scp: ["pocbackendapi"],
  })}`;
  assert.equal((await proxy(request("/api/okta-function/profile", second))).headers.get("x-middleware-next"), "1");
  assert.equal((await proxy(request("/api/okta-function/profile", original))).headers.get("x-middleware-next"), "1");
  assert.equal((await proxy(request("/api/profile", second))).status, 401);
  const idToken = `Bearer ${await token({
    iss: environment.OKTA_FUNCTION_ISSUER, aud: policy.clientId, cid: undefined, scp: undefined,
  })}`;
  assert.equal((await proxy(request("/api/okta-function/profile", idToken))).headers.get("x-middleware-next"), "1");
});
