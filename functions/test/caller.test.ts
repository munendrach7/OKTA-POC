import assert from "node:assert/strict";
import test from "node:test";
import { authorizeCaller, getAuthorizedCaller } from "../src/caller.js";
import { HttpRequest, InvocationContext } from "@azure/functions";
import { profile } from "../src/functions/profile.js";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { IdTokenFailure, makeIdTokenVerifier } from "../src/id-token.js";

const idPolicy = { issuer: "https://issuer.example/oauth2/default", clientId: "spa-client" };
const keys = await generateKeyPair("RS256");
const jwk = await exportJWK(keys.publicKey);
const verifyId = makeIdTokenVerifier(idPolicy, createLocalJWKSet({ keys: [{ ...jwk, kid: "id-key", alg: "RS256" }] }));
async function idToken(overrides: Record<string, unknown> = {}, key = keys.privateKey) {
  return new SignJWT({
    iss: idPolicy.issuer, aud: idPolicy.clientId, sub: "okta-user",
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300,
    nonce: "sdk-validated-login-nonce", email: "user@example.test", ...overrides,
  }).setProtectedHeader({ alg: "RS256", kid: "id-key" }).sign(key);
}

const header = (oid: string, appid: string) => Buffer.from(JSON.stringify({
  auth_typ: "aad",
  claims: [{ typ: "oid", val: oid }, { typ: "appid", val: appid }],
})).toString("base64");
const policy = { objectId: "bff-object", clientId: "bff-client", easyAuthEnforced: true };

test("accepts only the expected workload with both restrictions", () => {
  assert.equal(authorizeCaller(header("bff-object", "bff-client"), policy), true);
  assert.equal(authorizeCaller(header("someone-else", "bff-client"), policy), false);
  assert.equal(authorizeCaller(header("bff-object", "someone-else"), policy), false);
});

test("requires the assigned application role when configured", () => {
  const encoded = Buffer.from(JSON.stringify({
    auth_typ: "aad",
    claims: [
      { typ: "oid", val: "bff-object" }, { typ: "azp", val: "bff-client" },
      { typ: "roles", val: "Function.Invoke" },
    ],
  })).toString("base64");
  assert.equal(authorizeCaller(encoded, { ...policy, requiredRole: "Function.Invoke" }), true);
  assert.equal(authorizeCaller(header("bff-object", "bff-client"), { ...policy, requiredRole: "Function.Invoke" }), false);
});

test("fails closed without enforced EasyAuth, policy, or valid principal", () => {
  assert.equal(authorizeCaller(header("bff-object", "bff-client"), { ...policy, easyAuthEnforced: false }), false);
  assert.equal(authorizeCaller(header("bff-object", "bff-client"), { easyAuthEnforced: true }), false);
  assert.equal(authorizeCaller(null, policy), false);
  assert.equal(authorizeCaller("garbage", policy), false);
});

test("returns only verified allowlisted workload claims, including mapped EasyAuth claim names", () => {
  const encoded = Buffer.from(JSON.stringify({
    auth_typ: "aad",
    claims: [
      { typ: "http://schemas.microsoft.com/identity/claims/objectidentifier", val: "bff-object" },
      { typ: "http://schemas.microsoft.com/identity/claims/applicationid", val: "bff-client" },
      { typ: "http://schemas.microsoft.com/identity/claims/tenantid", val: "test-tenant" },
      { typ: "http://schemas.microsoft.com/ws/2008/06/identity/claims/role", val: "Function.Invoke" },
      { typ: "unrelated", val: "must-not-be-returned" },
    ],
  })).toString("base64");
  assert.deepEqual(getAuthorizedCaller(encoded, { ...policy, requiredRole: "Function.Invoke" }), {
    identityType: "managedIdentity", objectId: "bff-object", clientId: "bff-client",
    tenantId: "test-tenant", roles: ["Function.Invoke"],
  });
  assert.equal(getAuthorizedCaller(encoded, { ...policy, clientId: "someone-else" }), null);
});

test("Function independently verifies ID context only after workload authorization", async () => {
    const names = ["EASYAUTH_ENFORCED", "EXPECTED_CALLER_OBJECT_ID", "EXPECTED_CALLER_CLIENT_ID"] as const;
    const previous = names.map((name) => process.env[name]);
    Object.assign(process.env, {
      EASYAUTH_ENFORCED: "true", EXPECTED_CALLER_OBJECT_ID: "bff-object", EXPECTED_CALLER_CLIENT_ID: "bff-client",
    });
    const principal = Buffer.from(JSON.stringify({
      auth_typ: "aad",
      claims: [{ typ: "oid", val: "bff-object" }, { typ: "appid", val: "bff-client" }, { typ: "roles", val: "Function.Invoke" }],
    })).toString("base64");
    const user = { email: "user@example.test" };
    const makeRequest = (token: string, subject = "okta-user", caller = principal) => new HttpRequest({
      method: "GET", url: "https://function.example/api/profile",
      headers: {
        "x-ms-client-principal": caller, "x-okta-id-token": token, "x-okta-user-id": subject,
        "x-user-email": "forged@example.test",
      },
    });
    try {
      const response = await profile(makeRequest(await idToken({ unrelated: "private" })), new InvocationContext(), verifyId);
      assert.equal(response.status, 200);
      assert.deepEqual((response.jsonBody as { user: unknown }).user, user);
      const returned = response.jsonBody as { idTokenClaims: Record<string, unknown> };
      assert.equal(returned.idTokenClaims.sub, "okta-user");
      assert.equal("nonce" in returned.idTokenClaims, false);
      assert.equal("unrelated" in returned.idTokenClaims, false);
      for (const token of ["", "invalid", await idToken({ email: "unsafe user" }), await idToken({ sub: "other-user" })]) {
        assert.equal((await profile(makeRequest(token), new InvocationContext(), verifyId)).status, 401);
      }
      assert.equal((await profile(makeRequest(await idToken(), ""), new InvocationContext(), verifyId)).status, 401);
      let checked = false;
      assert.equal((await profile(makeRequest("invalid", "okta-user", header("wrong", "bff-client")),
        new InvocationContext(), async () => { checked = true; throw new IdTokenFailure(503); })).status, 403);
      assert.equal(checked, false);
      assert.equal((await profile(makeRequest(await idToken()), new InvocationContext(),
        async () => { throw new IdTokenFailure(503); })).status, 503);
    } finally {
      names.forEach((name, index) => {
        if (previous[index] === undefined) delete process.env[name];
        else process.env[name] = previous[index];
      });
    }
});

test("ID context accepts refresh tokens without nonce but rejects invalid credentials and malformed nonce", async () => {
  const rogue = await generateKeyPair("RS256");
  const rejected = (error: unknown) => error instanceof IdTokenFailure && error.status === 401;
  await assert.rejects(verifyId(await idToken({}, rogue.privateKey), "okta-user"), rejected);
  for (const overrides of [
    { iss: "https://evil.example" }, { aud: "other-spa" }, { sub: "other-user" },
    { exp: 1 }, { iat: undefined }, { iat: -1 }, { iat: Math.floor(Date.now() / 1000) + 60 },
    { nonce: "" }, { nonce: 123 }, { email: "not-an-email" },
    { azp: "other-spa" }, { aud: [idPolicy.clientId, "other-spa"], azp: undefined },
  ]) await assert.rejects(verifyId(await idToken(overrides), "okta-user"), rejected);
  const allowed = await verifyId(await idToken({ aud: [idPolicy.clientId, "another"], azp: idPolicy.clientId }), "okta-user");
  assert.deepEqual(allowed.aud, [idPolicy.clientId, "another"]);
  const refreshed = await verifyId(await idToken({ nonce: undefined }), "okta-user");
  assert.equal(refreshed.sub, "okta-user");
  await assert.rejects(verifyId(await idToken({ nonce: undefined }, rogue.privateKey), "okta-user"), rejected);
  await assert.rejects(verifyId(await idToken({ nonce: undefined, exp: 1 }), "okta-user"),
    (error: unknown) => error instanceof IdTokenFailure && error.reason === "ERR_JWT_EXPIRED");
});

test("ID verifier fails explicitly when discovery is unavailable or untrusted", async () => {
  for (const metadata of [
    { issuer: "https://evil.example", jwks_uri: `${idPolicy.issuer}/v1/keys` },
    { issuer: idPolicy.issuer, jwks_uri: "https://evil.example/keys" },
    { issuer: idPolicy.issuer, jwks_uri: "http://issuer.example/keys" },
    {},
  ]) {
    const verifier = makeIdTokenVerifier(idPolicy, undefined, async () => Response.json(metadata));
    await assert.rejects(verifier(await idToken(), "okta-user"), (error: unknown) =>
      error instanceof IdTokenFailure && error.status === 503);
  }
});

test("Function ID validation discovers and caches keys, then handles key rotation", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const rotated = await generateKeyPair("RS256");
  const rotatedJwk = await exportJWK(rotated.publicKey);
  let discoveries = 0;
  let keyRequests = 0;
  const remoteFetch = t.mock.method(globalThis, "fetch", async (input: string | URL | Request) => {
    if (String(input).endsWith("/.well-known/openid-configuration")) {
      discoveries++;
      return Response.json({ issuer: idPolicy.issuer, jwks_uri: `${idPolicy.issuer}/v1/keys` });
    }
    assert.equal(String(input), `${idPolicy.issuer}/v1/keys`);
    keyRequests++;
    return Response.json({ keys: keyRequests === 1 ? [{ ...jwk, kid: "id-key", alg: "RS256" }] :
      [{ ...rotatedJwk, kid: "rotated-id-key", alg: "RS256" }] });
  });
  const verify = makeIdTokenVerifier(idPolicy, undefined, remoteFetch);
  await verify(await idToken(), "okta-user");
  await verify(await idToken(), "okta-user");
  assert.equal(discoveries, 1);
  assert.equal(keyRequests, 1);
  t.mock.timers.tick(31_000);
  const token = await new SignJWT({
    iss: idPolicy.issuer, aud: idPolicy.clientId, sub: "okta-user", email: "user@example.test",
    nonce: "sdk-validated-login-nonce",
  }).setIssuedAt().setExpirationTime("2m").setProtectedHeader({ alg: "RS256", kid: "rotated-id-key" }).sign(rotated.privateKey);
  await verify(token, "okta-user");
  assert.equal(discoveries, 1);
  assert.equal(keyRequests, 2);
});
