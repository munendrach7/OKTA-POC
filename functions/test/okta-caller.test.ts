import assert from "node:assert/strict";
import test from "node:test";
import { HttpRequest, InvocationContext } from "@azure/functions";
import { getAuthorizedOktaCaller } from "../src/caller.js";
import { oktaProfile } from "../src/functions/okta-profile.js";

const policy = {
  easyAuthEnforced: true, issuer: "https://issuer.example/oauth2/function",
  audience: "function-client", clientId: "spa-client",
};
const validClaims = [
  { typ: "iss", val: policy.issuer }, { typ: "aud", val: policy.audience },
  { typ: "cid", val: policy.clientId }, { typ: "sub", val: "signed-user" },
  { typ: "scp", val: '["openid","pocbackendapi"]' },
];
const principal = (claims = validClaims, provider = "okta") =>
  Buffer.from(JSON.stringify({ auth_typ: provider, claims })).toString("base64");

test("authorizes an Easy Auth Okta access-token principal with the exact issuer, audience, SPA client and scope", () => {
  assert.deepEqual(getAuthorizedOktaCaller(principal(), policy), {
    identityType: "okta", subject: "signed-user", issuer: policy.issuer, audience: policy.audience,
    clientId: policy.clientId, scopes: ["openid", "pocbackendapi"],
  });
  const mapped = validClaims.filter((claim) => !["sub", "scp"].includes(claim.typ)).concat([
    { typ: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", val: "signed-user" },
    { typ: "http://schemas.microsoft.com/identity/claims/scope", val: "openid pocbackendapi" },
  ]);
  assert.ok(getAuthorizedOktaCaller(principal(mapped), policy));
});

test("rejects unenforced Easy Auth, incomplete policy, other providers, ID-token audiences and missing permissions", () => {
  assert.equal(getAuthorizedOktaCaller(principal(), { ...policy, easyAuthEnforced: false }), null);
  assert.equal(getAuthorizedOktaCaller(principal(), { ...policy, issuer: undefined }), null);
  assert.equal(getAuthorizedOktaCaller(principal(validClaims, "aad"), policy), null);
  for (const [type, value] of [
    ["iss", "https://issuer.example/oauth2/default"], ["aud", "api://default"],
    ["aud", policy.clientId], ["cid", "other-spa"], ["sub", ""],
    ["scp", '["api.read"]'], ["scp", '["pocbackendapi",12]'], ["scp", "[malformed"],
  ] as const) {
    const claims = validClaims.map((claim) => claim.typ === type ? { ...claim, val: value } : claim);
    assert.equal(getAuthorizedOktaCaller(principal(claims), policy), null);
  }
  assert.equal(getAuthorizedOktaCaller(principal([...validClaims, { typ: "aud", val: "other-audience" }]), policy), null);
  for (const input of [null, "garbage", Buffer.from("not JSON").toString("base64")]) {
    assert.equal(getAuthorizedOktaCaller(input, policy), null);
  }
});

test("the Okta Function ignores caller-supplied user context and fails closed without an authenticated principal", async () => {
  const environment = {
    EASYAUTH_ENFORCED: "true", OKTA_ISSUER: policy.issuer,
    OKTA_AUDIENCE: policy.audience, EXPECTED_OKTA_CLIENT_ID: policy.clientId,
  };
  const previous = Object.fromEntries(Object.keys(environment).map((key) => [key, process.env[key]]));
  Object.assign(process.env, environment);
  try {
    const request = (encoded?: string) => new HttpRequest({
      method: "GET", url: "https://function.example/api/okta-profile",
      headers: { ...(encoded ? { "x-ms-client-principal": encoded } : {}), "x-user-email": "forged@example.test" },
    });
    assert.equal((await oktaProfile(request(), new InvocationContext())).status, 403);
    const response = await oktaProfile(request(principal()), new InvocationContext());
    assert.equal(response.status, 200);
    assert.equal(response.jsonBody.caller.subject, "signed-user");
    assert.equal("user" in response.jsonBody, false);
  } finally {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
});
