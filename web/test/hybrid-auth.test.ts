import assert from "node:assert/strict";
import test, { after, before } from "node:test";
import { randomBytes } from "node:crypto";
import { exportJWK, generateKeyPair, jwtDecrypt, SignJWT } from "jose";
import * as oidc from "openid-client";
import { NextRequest } from "next/server.js";
import { createHybridAuthHandler } from "../src/lib/hybrid-auth-server.ts";
import { HybridAuthClient, parseMemoryTokens } from "../src/lib/hybrid-auth-client.ts";

const origin = "https://app.example";
const issuer = "https://issuer.example/oauth2/default";
const clientId = "test-spa";
const key = randomBytes(32);
const environment = { APP_ORIGIN: origin, AUTH_COOKIE_KEY: key.toString("base64url"), OKTA_ISSUER: issuer, OKTA_CLIENT_ID: clientId };
const previous = Object.fromEntries(Object.keys(environment).map(name => [name, process.env[name]]));
before(() => { Object.assign(process.env, environment); });
after(() => {
  for (const [name, value] of Object.entries(previous)) {
    if (value === undefined) delete process.env[name]; else process.env[name] = value;
  }
});
const keys = await generateKeyPair("RS256");
const jwk = { ...await exportJWK(keys.publicKey), alg: "RS256", kid: "auth-key" };

async function idToken(nonce?: string, overrides: Record<string, unknown> = {}) {
  return new SignJWT({
    iss: issuer, aud: clientId, sub: "signed-user", iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600, email: "user@example.test", ...(nonce ? { nonce } : {}), ...overrides,
  }).setProtectedHeader({ alg: "RS256", kid: jwk.kid }).sign(keys.privateKey);
}

function fixture() {
  const jar = new Map<string, string>();
  const requests: URLSearchParams[] = [];
  let nonce: string | undefined;
  let grantError: string | undefined;
  let subject = "signed-user";
  let claimsOverride: Record<string, unknown> = {};
  let forgedSignature = false;
  const config = new oidc.Configuration({
    issuer, authorization_endpoint: `${issuer}/v1/authorize`, token_endpoint: `${issuer}/v1/token`,
    jwks_uri: `${issuer}/v1/keys`, revocation_endpoint: `${issuer}/v1/revoke`,
  }, clientId, { token_endpoint_auth_method: "none", id_token_signed_response_alg: "RS256" }, oidc.None());
  config[oidc.customFetch] = async (input, init) => {
    if (String(input) === `${issuer}/v1/keys`) return Response.json({ keys: [jwk] });
    const body = new URLSearchParams(String(init?.body));
    requests.push(body);
    if (String(input) === `${issuer}/v1/revoke`) return new Response(null, { status: 200 });
    assert.equal(String(input), `${issuer}/v1/token`);
    if (grantError) return Response.json({ error: grantError }, { status: grantError === "temporarily_unavailable" ? 503 : 400 });
    let signedIdToken = await idToken(body.get("grant_type") === "authorization_code" ? nonce : undefined, { sub: subject, ...claimsOverride });
    if (forgedSignature) {
      const parts = signedIdToken.split(".");
      parts[2] = `${parts[2]!.startsWith("A") ? "B" : "A"}${parts[2]!.slice(1)}`;
      signedIdToken = parts.join(".");
    }
    return Response.json({
      token_type: "Bearer", access_token: "access-token-in-memory", expires_in: 3600,
      refresh_token: body.get("grant_type") === "refresh_token" ? "rotated-refresh-token" : "initial-refresh-token",
      id_token: signedIdToken,
      scope: "openid profile email offline_access api.read",
    });
  };
  oidc.enableNonRepudiationChecks(config);
  const handle = createHybridAuthHandler({ configuration: async () => config });
  let csrf = "";
  const request = async (action: string, body: Record<string, unknown> = {}, headers: Record<string, string> = {}) => {
    const response = await handle(new NextRequest(`${origin}/api/auth/${action}`, {
      method: action === "csrf" ? "GET" : "POST",
      headers: {
        Origin: origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json",
        "X-CSRF-Token": csrf, Cookie: [...jar].map(([name, value]) => `${name}=${value}`).join("; "), ...headers,
      },
      ...(action === "csrf" ? {} : { body: JSON.stringify(body) }),
    }), action);
    for (const cookie of response.cookies.getAll()) {
      if (cookie.maxAge === 0) jar.delete(cookie.name); else jar.set(cookie.name, cookie.value);
    }
    return response;
  };
  const login = async () => {
    const csrfResponse = await request("csrf");
    csrf = (await csrfResponse.json()).csrfToken;
    const start = await request("login", { returnPath: "/flow" });
    const authorization = new URL((await start.json()).authorizationUrl);
    nonce = authorization.searchParams.get("nonce")!;
    return { authorization, callback: () => request("callback", { code: "authorization-code", state: authorization.searchParams.get("state") }) };
  };
  return {
    jar, requests, request, login,
    failGrant: (value: string | undefined) => { grantError = value; },
    changeSubject: () => { subject = "other-user"; },
    overrideClaims: (value: Record<string, unknown>) => { claimsOverride = value; },
    forgeSignature: () => { forgedSignature = true; },
  };
}

test("server PKCE login, rotation and logout keep refresh tokens only in encrypted host-only HttpOnly cookies", async () => {
  const app = fixture();
  const login = await app.login();
  assert.equal(login.authorization.searchParams.get("code_challenge_method"), "S256");
  assert.equal(login.authorization.searchParams.get("redirect_uri"), `${origin}/login/callback`);
  const callback = await login.callback();
  assert.equal(callback.status, 200);
  const body = await callback.json();
  assert.equal(body.accessToken, "access-token-in-memory");
  assert.equal(body.returnPath, "/flow");
  assert.equal(JSON.stringify(body).includes("refresh"), false);
  const cookie = callback.cookies.get("__Host-entra-refresh")!;
  assert.equal(cookie.httpOnly, true);
  assert.equal(cookie.secure, true);
  assert.equal(cookie.sameSite, "lax");
  assert.equal(cookie.path, "/");
  assert.equal(cookie.domain, undefined);
  assert.equal(cookie.value.includes("initial-refresh-token"), false);
  const before = (await jwtDecrypt(cookie.value, key)).payload;
  assert.equal(before.token, "initial-refresh-token");
  assert.equal(before.accessToken, undefined);
  assert.equal(before.idToken, undefined);
  assert.equal(app.jar.has("__Host-entra-transaction"), false);
  const transactionRequest = app.requests[0]!;
  assert.equal(await oidc.calculatePKCECodeChallenge(transactionRequest.get("code_verifier")!), login.authorization.searchParams.get("code_challenge"));
  const refresh = await app.request("refresh");
  assert.equal(refresh.status, 200);
  assert.equal(JSON.stringify(await refresh.json()).includes("refresh"), false);
  const rotated = (await jwtDecrypt(app.jar.get("__Host-entra-refresh")!, key)).payload;
  assert.equal(rotated.token, "rotated-refresh-token");
  assert.equal(rotated.exp, before.exp, "Rotation must not extend the absolute session lifetime");
  const logout = await app.request("logout");
  assert.equal(logout.status, 204);
  assert.equal(app.jar.size, 0);
  assert.equal(app.requests.at(-1)?.get("token"), "rotated-refresh-token");
});

test("cross-origin, missing CSRF, tampered cookies and replayed login callbacks fail before token exchange", async () => {
  const app = fixture();
  const login = await app.login();
  const before = app.requests.length;
  const rejectedHeaders: Record<string, string>[] = [
    { Origin: "https://evil.example" }, { "Sec-Fetch-Site": "cross-site" },
    { "X-CSRF-Token": "" }, { "X-CSRF-Token": "x".repeat(43) },
  ];
  for (const headers of rejectedHeaders) {
    assert.equal((await app.request("refresh", {}, headers)).status, 403);
  }
  assert.equal(app.requests.length, before);
  assert.equal((await app.request("callback", { code: "code", state: "wrong-state" })).status, 401);
  assert.equal(app.requests.length, before);
  assert.equal((await login.callback()).status, 401);
  const fresh = await app.login();
  assert.equal((await fresh.callback()).status, 200);
  app.jar.set("__Host-entra-refresh", `${app.jar.get("__Host-entra-refresh")}tampered`);
  assert.equal((await app.request("refresh")).status, 401);
  assert.equal(app.jar.has("__Host-entra-refresh"), false);
});

test("the server rejects ID tokens with the wrong login nonce, issuer, client audience or signature", async () => {
  for (const claims of [{ nonce: "wrong-nonce" }, { iss: "https://evil.example" }, { aud: "other-client" }]) {
    const app = fixture();
    const login = await app.login();
    app.overrideClaims(claims);
    const response = await login.callback();
    assert.equal(response.status, 401);
    assert.equal(app.jar.has("__Host-entra-refresh"), false);
    assert.equal(JSON.stringify(await response.json()).includes("access-token-in-memory"), false);
  }
  const app = fixture();
  const login = await app.login();
  app.forgeSignature();
  assert.notEqual((await login.callback()).status, 200);
  assert.equal(app.jar.has("__Host-entra-refresh"), false);
});

test("renewal rejection clears the session, while provider outages preserve it and changed subjects are rejected", async () => {
  const app = fixture();
  assert.equal((await (await app.login()).callback()).status, 200);
  const cookie = app.jar.get("__Host-entra-refresh");
  app.failGrant("temporarily_unavailable");
  assert.equal((await app.request("refresh")).status, 503);
  assert.equal(app.jar.get("__Host-entra-refresh"), cookie);
  app.failGrant(undefined);
  app.changeSubject();
  assert.equal((await app.request("refresh")).status, 401);
  assert.equal(app.jar.has("__Host-entra-refresh"), false);
  const expired = fixture();
  await (await expired.login()).callback();
  expired.failGrant("invalid_grant");
  assert.equal((await expired.request("refresh")).status, 401);
  assert.equal(expired.jar.has("__Host-entra-refresh"), false);
});

test("browser restores only memory tokens, deduplicates refreshes and clears them after server logout", async () => {
  const token = await idToken();
  const response = { accessToken: "memory-access", idToken: token, expiresAt: Math.floor(Date.now() / 1000) + 3600, issuer, clientId };
  let refreshes = 0;
  let lockCalls = 0;
  const auth = new HybridAuthClient({
    exclusive: async action => { lockCalls++; return action(); },
    request: async (input, init) => {
      if (String(input).endsWith("/csrf")) return Response.json({ csrfToken: "test-csrf" });
      assert.equal(new Headers(init?.headers).get("x-csrf-token"), "test-csrf");
      assert.equal(init?.credentials, "same-origin");
      if (String(input).endsWith("/logout")) return new Response(null, { status: 204 });
      refreshes++;
      return Response.json(response);
    },
  });
  await Promise.all([auth.start(), auth.start()]);
  assert.equal(refreshes, 1);
  await Promise.all([auth.tokenManager.renew("accessToken"), auth.tokenManager.renew("accessToken")]);
  assert.equal(refreshes, 2);
  assert.equal((await auth.tokenManager.getTokens()).refreshToken, undefined);
  assert.equal(await auth.getOrRenewAccessToken(), "memory-access");
  assert.equal(auth.authStateManager.getAuthState()?.isAuthenticated, true);
  await auth.signOut();
  assert.deepEqual(await auth.tokenManager.getTokens(), {});
  assert.equal(auth.authStateManager.getAuthState()?.isAuthenticated, false);
  assert.equal(lockCalls, 3);
  assert.throws(() => parseMemoryTokens({ ...response, refreshToken: "must-not-reach-browser" }));
  const expiredLogout = new HybridAuthClient({
    exclusive: async action => action(),
    request: async input => String(input).endsWith("/csrf") ? Response.json({ csrfToken: "test-csrf" }) :
      String(input).endsWith("/logout") ? Response.json({ error: "session_invalid" }, { status: 401 }) : Response.json(response),
  });
  await expiredLogout.start();
  await expiredLogout.signOut();
  assert.deepEqual(await expiredLogout.tokenManager.getTokens(), {});
});
