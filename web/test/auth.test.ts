import assert from "node:assert/strict";
import test from "node:test";
import type { Tokens } from "@okta/okta-auth-js";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { AuthFailure, makeVerifier } from "../src/lib/okta-verifier.ts";
import { safeReturnPath } from "../src/lib/redirect.ts";
import { createProfileRelay, FunctionIdTokenFailure } from "../src/lib/relay.ts";
import { withOktaAuth, withOktaAccessUser } from "../src/lib/protected-route.ts";
import { fetchProtectedProfile, SignInRequired } from "../src/lib/browser-api.ts";
import { parseProfileResponse, type ProfileResponse } from "../src/lib/profile-response.ts";

const profileResponse: ProfileResponse = {
  service: "profile-function",
  message: "service success",
  user: { email: "user@example.test" },
  idTokenClaims: {
    iss: "https://issuer.example/oauth2/default", aud: "spa-client", sub: "okta-user-id",
    iat: 100, exp: 200, email: "user@example.test",
  },
  caller: {
    identityType: "managedIdentity",
    objectId: "bff-object",
    clientId: "bff-client",
    tenantId: "test-tenant",
    roles: ["Function.Invoke"],
  },
};

const policy = { issuer: "https://issuer.example/oauth2/default", audience: "api://default", clientId: "spa-client" };
const functionUser = { subject: "okta-user-id", idToken: "opaque-id-token" };
const keys = await generateKeyPair("RS256");
const jwk = await exportJWK(keys.publicKey);
const verify = makeVerifier(policy, createLocalJWKSet({ keys: [{ ...jwk, kid: "test-key", alg: "RS256" }] }));
async function token(overrides: Record<string, unknown> = {}, key = keys.privateKey) {
  return new SignJWT({
    iss: policy.issuer, aud: policy.audience, sub: "test-subject", cid: policy.clientId,
    scp: ["api.read"], iat: Math.floor(Date.now() / 1000), nonce: "login-transaction-nonce",
    exp: Math.floor(Date.now() / 1000) + 120, ...overrides,
  }).setProtectedHeader({ alg: "RS256", kid: "test-key" }).sign(key);
}
const rejected = (status: number) => (error: unknown) => error instanceof AuthFailure && error.status === status;

test("accepts a cryptographically valid scoped access token", async () => {
  assert.deepEqual(await verify(`Bearer ${await token()}`), { subject: "test-subject", issuer: policy.issuer });
});
test("rejects forged, expired, wrong issuer/audience/client and ID tokens", async () => {
  const rogue = await generateKeyPair("RS256");
  await assert.rejects(verify(`Bearer ${await token({}, rogue.privateKey)}`), rejected(401));
  for (const overrides of [
    { exp: 1 }, { iss: "https://evil.example" }, { aud: "other-api" },
    { cid: "other-spa" }, { sub: "" }, { exp: undefined },
    { aud: policy.clientId, cid: undefined, scp: undefined },
    { iat: undefined }, { iat: Math.floor(Date.now() / 1000) + 60 }, { iat: -1 },
  ]) await assert.rejects(verify(`Bearer ${await token(overrides)}`), rejected(401));
});
test("missing scope is forbidden; malformed authorization is unauthorized", async () => {
  await assert.rejects(verify(`Bearer ${await token({ scp: ["openid"] })}`), rejected(403));
  await assert.rejects(verify(`Bearer ${await token({ scp: "api.read" })}`), rejected(403));
  for (const value of [null, "", "Basic abc", "Bearer abc", "Bearer abc.def.ghi extra"]) {
    await assert.rejects(verify(value), rejected(401));
  }
});
test("key infrastructure failures are service unavailable, not invalid credentials", async () => {
  const unavailable = makeVerifier(policy, async () => { throw new TypeError("Network unavailable"); });
  await assert.rejects(unavailable(`Bearer ${await token()}`), rejected(503));
});
test("resolves the signed access-token uid independently of a customizable subject", async () => {
  const identity = await verify(`Bearer ${await token({ sub: "login@example.test", uid: "okta-user-id" })}`);
  assert.equal(identity.subject, "login@example.test");
  assert.equal(identity.userId, "okta-user-id");
  assert.equal(identity.issuer, policy.issuer);
  for (const uid of ["", 123]) {
    await assert.rejects(verify(`Bearer ${await token({ uid })}`), rejected(401));
  }
});
test("callback permits only local paths", () => {
  for (const value of ["https://evil.example/", "//evil.example", "/\\evil.example", "/login/callback", "/\nevil"]) {
    assert.equal(safeReturnPath(value, "https://app.example"), "/");
  }
  assert.equal(safeReturnPath("/?signedIn=yes", "https://app.example"), "/?signedIn=yes");
});
test("relay uses only workload bearer and fixed profile target", async () => {
  const config = { url: "https://function.example/api/profile", scope: "api://00000000-0000-0000-0000-000000000000/.default" };
  let requestedScope = "";
  const credential = { getToken: async (scope: string | string[]) => {
    requestedScope = String(scope);
    return { token: "ephemeral-workload-test-value", expiresOnTimestamp: Date.now() + 60_000 };
  } };
  const fakeFetch: typeof fetch = async (input, init) => {
    assert.equal(String(input), config.url);
    assert.equal(new Headers(init?.headers).get("authorization"), "Bearer ephemeral-workload-test-value");
    assert.equal(new Headers(init?.headers).get("x-okta-id-token"), functionUser.idToken);
    assert.equal(new Headers(init?.headers).get("x-okta-user-id"), functionUser.subject);
    assert.equal(new Headers(init?.headers).get("x-user-id"), null);
    assert.equal(new Headers(init?.headers).get("x-user-issuer"), null);
    assert.equal(new Headers(init?.headers).get("x-user-email"), null);
    assert.equal(init?.redirect, "error");
    assert.equal(init?.method, "GET");
    return Response.json({ ...profileResponse, untrustedExtra: "ignored" });
  };
  assert.deepEqual(await createProfileRelay(config, credential, fakeFetch)(functionUser), profileResponse);
  assert.equal(requestedScope, config.scope);
  assert.throws(() => createProfileRelay({ ...config, url: "https://function.example/api/other" }, credential, fakeFetch));
  await assert.rejects(createProfileRelay(config, { getToken: async () => null }, fakeFetch)(functionUser));
  await assert.rejects(createProfileRelay(config, credential, async () => new Response(null, { status: 403 }))(functionUser));
  await assert.rejects(createProfileRelay(config, credential, async () =>
    Response.json({ ...profileResponse, idTokenClaims: { ...profileResponse.idTokenClaims, sub: "other-user" } }))(functionUser), /context mismatch/);
  for (const status of [401, 503] as const) {
    await assert.rejects(createProfileRelay(config, credential, async () =>
      Response.json({ code: status === 401 ? "id_token_invalid" : "authentication_unavailable" }, { status }))(functionUser),
    (error: unknown) => error instanceof FunctionIdTokenFailure && error.status === status);
  }
});

test("user routes verify only the access token and forward opaque ID context for Function validation", async () => {
  let calls = 0;
  const route = withOktaAccessUser(async (_request, identity) => {
    calls++;
    assert.equal("email" in identity, false);
    return Response.json({ userId: identity.userId, idToken: identity.idToken });
  }, ["api.read"], verify);
  const request = (bearer: string, id: string | null) => new Request("https://app.example/api/profile", {
    headers: {
      Authorization: `Bearer ${bearer}`, "X-User-Id": "forged-user",
      "X-Okta-User-Id": "forged-user", "X-User-Issuer": "https://evil.example",
      ...(id !== null ? { "X-Okta-Id-Token": id } : {}),
      "X-User-Email": "forged@example.test",
    },
  });
  const bearer = await token({ uid: "okta-user-id" });
  for (const id of ["not-a-jwt", "", null]) {
    const response = await route(request(bearer, id));
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { userId: "okta-user-id", idToken: id });
  }
  assert.equal((await route(request(await token(), "not-a-jwt"))).status, 401);
  assert.equal((await route(request(await token({ uid: "okta-user-id", scp: [] }), "not-a-jwt"))).status, 403);
  assert.equal((await route(request(await token({ uid: "okta-user-id", exp: 1 }), "not-a-jwt"))).status, 401);
  assert.equal(calls, 3);
});

test("relay sends invalid or missing ID context to the Function and preserves its authentication rejection", async () => {
  for (const idToken of ["not-a-jwt", "", null]) {
    let upstreamCalls = 0;
    const relay = createProfileRelay({
      url: "https://function.example/api/profile",
      scope: "api://00000000-0000-0000-0000-000000000000/.default",
    }, { getToken: async () => ({ token: "workload-token", expiresOnTimestamp: Date.now() + 60_000 }) },
    async (_input, init) => {
      upstreamCalls++;
      const headers = new Headers(init?.headers);
      assert.equal(headers.get("authorization"), "Bearer workload-token");
      assert.equal(headers.get("x-okta-id-token"), idToken);
      assert.equal(headers.get("x-okta-user-id"), "okta-user-id");
      assert.equal(headers.get("x-user-email"), null);
      return Response.json({ code: "id_token_invalid" }, { status: 401 });
    });
    await assert.rejects(relay({ subject: "okta-user-id", idToken }),
      (error: unknown) => error instanceof FunctionIdTokenFailure && error.status === 401);
    assert.equal(upstreamCalls, 1);
  }
});

test("protected routes recheck permissions and expiry before invoking handlers", async (t) => {
  const now = Date.now();
  t.mock.timers.enable({ apis: ["Date"], now });
  let handlerCalls = 0;
  const handler = async (_request: Request, identity: { subject: string }) => {
    handlerCalls++;
    return Response.json(identity);
  };
  const readRoute = withOktaAuth(handler, ["api.read"], verify);
  const writeRoute = withOktaAuth(handler, ["api.write"], verify);
  const accessToken = await token();
  const request = () => new Request("https://app.example/api/profile", {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  assert.equal((await readRoute(request())).status, 200);
  const forbidden = await writeRoute(request());
  assert.equal(forbidden.status, 403);
  assert.match(forbidden.headers.get("WWW-Authenticate") ?? "", /api.write/);
  t.mock.timers.tick(121_000);
  assert.equal((await readRoute(request())).status, 401);
  assert.equal(handlerCalls, 1);
});

test("relay shares token acquisition across concurrent calls and refreshes expired tokens", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  let acquisitions = 0;
  let apiCalls = 0;
  const relay = createProfileRelay({
    url: "https://function.example/api/profile",
    scope: "api://00000000-0000-0000-0000-000000000000/.default",
  }, {
    getToken: async () => ({
      token: `workload-${++acquisitions}`,
      expiresOnTimestamp: Date.now() + 600_000,
    }),
  }, async (_input, init) => {
    apiCalls++;
    assert.equal(new Headers(init?.headers).get("authorization"), `Bearer workload-${acquisitions}`);
    return Response.json(profileResponse);
  });
  await Promise.all(Array.from({ length: 10 }, () => relay(functionUser)));
  await relay(functionUser);
  assert.equal(acquisitions, 1);
  assert.equal(apiCalls, 11);
  t.mock.timers.tick(600_000);
  await relay(functionUser);
  assert.equal(acquisitions, 2);
  assert.equal(apiCalls, 12);
});

test("failed workload token acquisition is not cached and does not call the Function", async () => {
  let acquisitions = 0;
  let apiCalls = 0;
  const relay = createProfileRelay({
    url: "https://function.example/api/profile",
    scope: "api://00000000-0000-0000-0000-000000000000/.default",
  }, {
    getToken: async () => {
      if (++acquisitions === 1) throw new Error("Identity unavailable");
      return { token: "workload-recovered", expiresOnTimestamp: Date.now() + 600_000 };
    },
  }, async () => {
    apiCalls++;
    return Response.json(profileResponse);
  });
  await assert.rejects(relay(functionUser), /Identity unavailable/);
  assert.equal(apiCalls, 0);
  await relay(functionUser);
  assert.equal(acquisitions, 2);
  assert.equal(apiCalls, 1);
});

function browserTokens(expired?: "accessToken" | "idToken"): Tokens {
  const common = { authorizeUrl: "https://issuer.example/authorize", scopes: ["openid", "email", "api.read"], expiresAt: 200 };
  return {
    accessToken: { ...common, accessToken: "sdk-current-token", tokenType: "Bearer", userinfoUrl: "https://issuer.example/userinfo",
      expiresAt: expired === "accessToken" ? 0 : 200 },
    idToken: { ...common, idToken: "sdk-id-token", issuer: policy.issuer, clientId: policy.clientId,
      claims: { sub: "okta-user-id", email: "user@example.test" }, expiresAt: expired === "idToken" ? 0 : 200 },
  };
}

test("browser sends valid token pairs only to the BFF without user headers, forced renewal, or retries", async () => {
  const auth = {
    tokenManager: {
      getTokens: async () => browserTokens(),
      hasExpired: (token: { expiresAt: number }) => token.expiresAt === 0,
      renew: async () => { assert.fail("Valid tokens should not be renewed"); },
    },
  };
  for (const status of [200, 401, 403, 502]) {
    let calls = 0;
    const response = await fetchProtectedProfile(auth, async (url, init) => {
      assert.equal(url, "/api/profile");
      assert.equal(new Headers(init?.headers).get("authorization"), "Bearer sdk-current-token");
      assert.equal(new Headers(init?.headers).get("x-okta-id-token"), "sdk-id-token");
      assert.equal(new Headers(init?.headers).get("x-user-id"), null);
      assert.equal(new Headers(init?.headers).get("x-user-issuer"), null);
      assert.equal(new Headers(init?.headers).get("x-user-email"), null);
      calls++;
      return new Response(null, { status });
    });
    assert.equal(response.status, status);
    assert.equal(calls, 1);
  }
});

test("browser renews either expired token and rereads the token set, including an updated access token", async () => {
  for (const expired of ["accessToken", "idToken"] as const) {
    let tokens = browserTokens(expired);
    let renewals = 0;
    await fetchProtectedProfile({ tokenManager: {
      getTokens: async () => tokens,
      hasExpired: (token: { expiresAt: number }) => token.expiresAt === 0,
      renew: async (key: string) => {
        assert.equal(key, "accessToken");
        renewals++;
        tokens = browserTokens();
        tokens.accessToken!.accessToken = "renewed-access";
        tokens.idToken!.idToken = "renewed-id";
        return tokens.accessToken;
      },
    } }, async (_input, init) => {
      assert.equal(new Headers(init?.headers).get("authorization"), "Bearer renewed-access");
      assert.equal(new Headers(init?.headers).get("x-okta-id-token"), "renewed-id");
      return new Response();
    });
    assert.equal(renewals, 1);
  }
});

test("browser fails closed when token renewal fails or does not restore both tokens", async () => {
  for (const fails of [false, true]) {
    let calls = 0;
    await assert.rejects(fetchProtectedProfile({ tokenManager: {
      getTokens: async () => ({}),
      hasExpired: () => false,
      renew: async () => { if (fails) throw new Error("Refresh token expired"); return undefined; },
    } }, async () => { calls++; return new Response(); }), SignInRequired);
    assert.equal(calls, 0);
  }
});

test("caller response exposes only allowlisted workload and Function-verified ID claims", () => {
  const body = {
    ...profileResponse,
    caller: { ...profileResponse.caller, accessToken: "must-not-be-forwarded", extraClaim: "ignored" },
    user: { ...profileResponse.user, id: "not-returned", issuer: policy.issuer },
    idTokenClaims: { ...profileResponse.idTokenClaims, nonce: "must-not-be-returned", rawToken: "must-not-be-returned" },
  };
  assert.deepEqual(parseProfileResponse(body), profileResponse);
  assert.throws(() => parseProfileResponse({ ...body, caller: { ...body.caller, roles: "Function.Invoke" } }));
  assert.throws(() => parseProfileResponse({ service: "profile-function", message: "missing caller" }));
  assert.throws(() => parseProfileResponse({ ...body, user: { email: "" } }));
  assert.throws(() => parseProfileResponse({ ...body, user: null }));
  assert.throws(() => parseProfileResponse({ ...body, idTokenClaims: undefined }));
  assert.throws(() => parseProfileResponse({ ...body, idTokenClaims: { ...body.idTokenClaims, sub: "" } }));
  assert.throws(() => parseProfileResponse({ ...body, idTokenClaims: { ...body.idTokenClaims, email: "other@example.test" } }));
});

test("discovers trusted JWKS, caches keys, and refreshes for a rotated signing key", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const rotated = await generateKeyPair("RS256");
  const rotatedJwk = await exportJWK(rotated.publicKey);
  let discoveryRequests = 0;
  let keyRequests = 0;
  t.mock.method(globalThis, "fetch", async (input: string | URL | Request) => {
    if (String(input).endsWith("/.well-known/openid-configuration")) {
      discoveryRequests++;
      return Response.json({ issuer: policy.issuer, jwks_uri: `${policy.issuer}/v1/keys` });
    }
    assert.equal(String(input), `${policy.issuer}/v1/keys`);
    keyRequests++;
    return Response.json({ keys: keyRequests === 1 ? [{ ...jwk, kid: "test-key", alg: "RS256" }] :
      [{ ...rotatedJwk, kid: "rotated-key", alg: "RS256" }] });
  });

  const remoteVerify = makeVerifier(policy);
  const original = await token();
  await remoteVerify(`Bearer ${original}`);
  await remoteVerify(`Bearer ${original}`);
  assert.equal(discoveryRequests, 1);
  assert.equal(keyRequests, 1);
  t.mock.timers.tick(31_000);
  const next = await new SignJWT({
    iss: policy.issuer, aud: policy.audience, sub: "user", cid: policy.clientId, scp: ["api.read"],
  }).setIssuedAt().setExpirationTime("2m").setProtectedHeader({ alg: "RS256", kid: "rotated-key" }).sign(rotated.privateKey);
  await remoteVerify(`Bearer ${next}`);
  assert.equal(discoveryRequests, 1);
  assert.equal(keyRequests, 2);
});

test("BFF rejects untrusted OIDC discovery and retries transient discovery failures", async (t) => {
  for (const metadata of [
    { issuer: "https://evil.example", jwks_uri: `${policy.issuer}/v1/keys` },
    { issuer: policy.issuer, jwks_uri: "https://evil.example/keys" },
    { issuer: policy.issuer, jwks_uri: "http://issuer.example/keys" },
  ]) {
    t.mock.method(globalThis, "fetch", async () => Response.json(metadata));
    await assert.rejects(makeVerifier(policy)(`Bearer ${await token()}`), rejected(503));
    t.mock.restoreAll();
  }
  let attempts = 0;
  t.mock.method(globalThis, "fetch", async (input: string | URL | Request) => {
    if (String(input).endsWith("/.well-known/openid-configuration")) {
      if (++attempts === 1) throw new TypeError("Network unavailable");
      return Response.json({ issuer: policy.issuer, jwks_uri: `${policy.issuer}/v1/keys` });
    }
    return Response.json({ keys: [{ ...jwk, kid: "test-key", alg: "RS256" }] });
  });
  const verify = makeVerifier(policy);
  const access = `Bearer ${await token()}`;
  await assert.rejects(verify(access), rejected(503));
  await verify(access);
  assert.equal(attempts, 2);
});
