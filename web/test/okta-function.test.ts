import assert from "node:assert/strict";
import test from "node:test";
import { OktaAuth, type StorageOptions, type Tokens } from "@okta/okta-auth-js";
import { createOktaFunctionRelay, createOktaFunctionHandler } from "../src/lib/okta-function-relay.ts";
import { createRateLimiter } from "../src/lib/rate-limit.ts";
import type { OktaFunctionProfile } from "../src/lib/profile-response.ts";
import { fetchOktaFunctionProfile, SignInRequired } from "../src/lib/browser-api.ts";
import { oktaCookieOptions, oktaFunctionOptions } from "../src/lib/okta-client.ts";
import { oktaFunctionConfig, publicConfig } from "../src/lib/server-config.ts";

const policy = { issuer: "https://issuer.example/oauth2/function", audience: "function-client", clientId: "spa-client" };
const identity = { subject: "signed-user", issuer: policy.issuer };
const profile = {
  service: "okta-profile-function", message: "verified",
  caller: { identityType: "okta", ...identity, audience: policy.audience, clientId: policy.clientId, scopes: ["pocbackendapi"] },
} satisfies OktaFunctionProfile;

test("the separate Function sign-in uses its own client ID without changing the Entra flow", (t) => {
  const names = ["OKTA_ISSUER", "OKTA_CLIENT_ID", "OKTA_FUNCTION_ISSUER", "OKTA_FUNCTION_CLIENT_ID", "OKTA_FUNCTION_AUDIENCE"];
  const previous = Object.fromEntries(names.map(name => [name, process.env[name]]));
  Object.assign(process.env, {
    OKTA_ISSUER: "https://issuer.example/oauth2/default", OKTA_CLIENT_ID: "original-client",
    OKTA_FUNCTION_ISSUER: policy.issuer, OKTA_FUNCTION_CLIENT_ID: policy.clientId,
    OKTA_FUNCTION_AUDIENCE: policy.audience,
  });
  t.after(() => {
    for (const name of names) {
      if (previous[name] === undefined) delete process.env[name];
      else process.env[name] = previous[name];
    }
  });
  assert.deepEqual(publicConfig(), { issuer: "https://issuer.example/oauth2/default", clientId: "original-client" });
  assert.deepEqual(oktaFunctionConfig(), policy);
  delete process.env.OKTA_FUNCTION_CLIENT_ID;
  assert.throws(() => oktaFunctionConfig(), /Missing configuration: OKTA_FUNCTION_CLIENT_ID/);
});
test("the separate SDK transaction and token storage remain isolated from legacy original-client keys", () => {
  const backing = new Map<string, string>();
  const tokenStorageOptions: StorageOptions[] = [];
  const storage = {
    getItem: (key: string) => backing.get(key),
    setItem: (key: string, value: string) => { backing.set(key, value); },
    removeItem: (key: string) => { backing.delete(key); },
  };
  const storageUtil = {
    storage: {
      get: (name: string) => backing.get(name) ?? "",
      set: (name: string, value: string) => { backing.set(name, value); return value; },
      delete: (name: string) => { backing.delete(name); return ""; },
    },
    testStorageType: () => true,
    findStorageType: (types: import("@okta/okta-auth-js").StorageType[]) => {
      assert.ok(types.length > 0, "Overridden SDK storage sections must retain their storage type configuration");
      return types[0]!;
    },
    getStorageByType: (type: string, options?: StorageOptions) => {
      if (options?.useSeparateCookies) {
        assert.equal(type, "cookie");
        assert.deepEqual(options.storageTypes, []);
        assert.equal(options.secure, true);
        assert.equal(options.sameSite, "lax");
        assert.equal(options.sessionCookie, true);
        tokenStorageOptions.push(options);
      }
      return storage;
    },
  };
  const original = new OktaAuth({
    issuer: "https://issuer.example/oauth2/default", clientId: policy.clientId, storageUtil,
    ...oktaCookieOptions,
    // Node's SDK omits these browser-only default storage sections.
    storageManager: {
      ...oktaCookieOptions.storageManager,
      "shared-transaction": { storageTypes: ["localStorage"] },
      "original-uri": { storageTypes: ["localStorage"] },
    },
  });
  const separate = new OktaAuth({ issuer: policy.issuer, clientId: policy.clientId, ...oktaFunctionOptions, storageUtil });
  for (const getStorage of [
    (auth: OktaAuth) => auth.storageManager.getTransactionStorage(),
    (auth: OktaAuth) => auth.storageManager.getSharedTansactionStorage(),
    (auth: OktaAuth) => auth.storageManager.getOriginalUriStorage(),
    (auth: OktaAuth) => auth.tokenManager.getStorage(),
  ]) {
    getStorage(original).setStorage({ marker: "original" });
    getStorage(separate).setStorage({ marker: "separate" });
    assert.deepEqual(getStorage(original).getStorage(), { marker: "original" });
    assert.deepEqual(getStorage(separate).getStorage(), { marker: "separate" });
  }
  assert.equal(tokenStorageOptions.length, 2);
  original.tokenManager.getStorage().clearStorage();
  assert.deepEqual(original.tokenManager.getStorage().getStorage(), {});
  assert.deepEqual(separate.tokenManager.getStorage().getStorage(), { marker: "separate" });
});

test("the second relay forwards the exact access token to its fixed HTTPS Function, without ID tokens or user headers", async () => {
  const config = { ...policy, url: "https://function.example/api/okta-profile" };
  const authorization = "Bearer access.token.signature";
  const relay = createOktaFunctionRelay(config, async (input, init) => {
    assert.equal(String(input), config.url);
    assert.deepEqual(Object.fromEntries(new Headers(init?.headers)), {
      accept: "application/json", authorization,
    });
    assert.equal(init?.redirect, "error");
    assert.equal(init?.cache, "no-store");
    return Response.json({ ...profile, rawToken: "must-not-be-returned" });
  });
  assert.deepEqual(await relay(authorization), { status: 200, profile });
  for (const url of ["http://function.example/api/okta-profile", "https://function.example/api/profile", `${config.url}?redirect=elsewhere`]) {
    assert.throws(() => createOktaFunctionRelay({ ...config, url }));
  }
});

test("missing and invalid credentials reach the Function, whose 401/403 is propagated without BFF validation", async () => {
  for (const status of [401, 403]) {
    let calls = 0;
    const challenge = 'Bearer realm="function"';
    const relay = createOktaFunctionRelay({ url: "https://function.example/api/okta-profile" }, async (_input, init) => {
      calls++;
      assert.equal(new Headers(init?.headers).get("x-ms-client-principal"), null);
      assert.equal(new Headers(init?.headers).get("x-user-email"), null);
      return new Response("Untrusted upstream error body", { status, headers: { "WWW-Authenticate": challenge } });
    });
    const received: Array<string | null> = [];
    const handler = createOktaFunctionHandler(async (authorization) => {
      received.push(authorization);
      return relay(authorization);
    }, () => { assert.fail("Rejected upstream authentication must not consume authenticated-user quota"); });
    for (const authorization of [null, "Bearer invalid", "Bearer header.payload.bad-signature"]) {
      const request = new Request("https://app.example/api/okta-function/profile?target=https://evil.example", {
        headers: {
          ...(authorization ? { Authorization: authorization } : {}),
          "X-User-Email": "forged@example.test", "X-Ms-Client-Principal": "forged",
        },
      });
      const response = await handler(request);
      assert.equal(response.status, status);
      assert.equal(response.headers.get("WWW-Authenticate"), challenge);
      assert.equal(response.headers.get("Cache-Control"), "no-store");
      assert.deepEqual(await response.json(), {
        error: "The Function authentication layer rejected the request.", code: "function_auth_rejected",
      });
    }
    assert.deepEqual(received, [null, "Bearer invalid", "Bearer header.payload.bad-signature"]);
    assert.equal(calls, 3);
  }
});

test("response quota uses only the Function-returned identity and therefore runs after every upstream call", async () => {
  let upstreamCalls = 0;
  const handler = createOktaFunctionHandler(async () => {
    upstreamCalls++;
    return { status: 200, profile };
  }, createRateLimiter());
  for (let i = 0; i < 6; i++) {
    const response = await handler(new Request("https://app.example/api/okta-function/profile", {
      headers: { Authorization: `Bearer opaque-token-${i}`, "X-User-Email": `forged-${i}@example.test` },
    }));
    assert.equal(response.status, i < 5 ? 200 : 429);
  }
  assert.equal(upstreamCalls, 6);
});

test("Function outages and malformed success responses fail explicitly without accepting a token locally", async () => {
  for (const request of [
    async () => { throw new Error("Function unavailable"); },
    async () => new Response(null, { status: 500 }),
    async () => Response.json({ message: "not an authenticated Function response" }),
  ]) {
    const handler = createOktaFunctionHandler(createOktaFunctionRelay({
      url: "https://function.example/api/okta-profile",
    }, request));
    const response = await handler(new Request("https://app.example/api/okta-function/profile"));
    assert.equal(response.status, 502);
    assert.equal((await response.json()).code, "function_unavailable");
  }
});

test("the second browser call needs only its own access token, renews when expired, and never sends an ID token", async () => {
  let expired = true;
  let renewals = 0;
  const tokens = (): Tokens => ({
    accessToken: {
      accessToken: expired ? "old" : "new-access-token", expiresAt: expired ? 0 : 200,
      scopes: ["pocbackendapi"], tokenType: "Bearer",
      authorizeUrl: `${policy.issuer}/v1/authorize`, userinfoUrl: `${policy.issuer}/v1/userinfo`,
    },
  });
  const auth = { tokenManager: {
    getTokens: async () => tokens(),
    hasExpired: (token: { expiresAt: number }) => token.expiresAt === 0,
    renew: async () => { renewals++; expired = false; return tokens().accessToken; },
  } };
  for (let i = 0; i < 2; i++) {
    await fetchOktaFunctionProfile(auth, async (input, init) => {
      assert.equal(input, "/api/okta-function/profile");
      assert.deepEqual(Object.fromEntries(new Headers(init?.headers)), { authorization: "Bearer new-access-token" });
      return Response.json(profile);
    });
  }
  assert.equal(renewals, 1);
  expired = true;
  await assert.rejects(fetchOktaFunctionProfile({ tokenManager: {
    ...auth.tokenManager, renew: async () => { throw new Error("Session ended"); },
  } }, async () => { assert.fail("Expired token must not be sent"); }), SignInRequired);
});
