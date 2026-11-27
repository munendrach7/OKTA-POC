import { generateKeyPairSync, sign } from "node:crypto";

const endpoint = process.env.IDENTITY_ENDPOINT;
const header = process.env.IDENTITY_HEADER;
const clientId = process.env.AZURE_CLIENT_ID;
const apiUrl = process.env.FUNCTION_API_URL;
const resource = process.env.FUNCTION_TOKEN_RESOURCE;

if (!endpoint || !header || !clientId || !apiUrl || !resource) {
  throw new Error("Managed identity probe configuration is incomplete.");
}

async function acquireToken(targetResource) {
  const url = new URL(endpoint);
  url.searchParams.set("api-version", "2019-08-01");
  url.searchParams.set("resource", targetResource);
  url.searchParams.set("client_id", clientId);
  const response = await fetch(url, {
    headers: { "X-IDENTITY-HEADER": header },
    signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) {
    throw new Error(`Managed identity token acquisition failed: ${response.status}`);
  }
  const body = await response.json();
  if (typeof body.access_token !== "string") {
    throw new Error("Managed identity endpoint returned no access token.");
  }
  return body.access_token;
}

async function assertStatus(label, expected, token, user, idToken) {
  const response = await fetch(apiUrl, {
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(user ? { "X-User-Email": user.email } : {}),
      ...(idToken ? { "X-Okta-Id-Token": idToken, "X-Okta-User-Id": "probe-user" } : {}),
    },
    signal: AbortSignal.timeout(120000),
  });
  if (response.status !== expected) {
    throw new Error(`${label}: expected ${expected}, received ${response.status}`);
  }
  if (token && expected === 401 && token !== "invalid-token" && label.includes("ID token")) {
    const body = await response.json();
    if (body.code !== "id_token_invalid") throw new Error("Expected Function-originated ID context rejection.");
  }
  console.log(JSON.stringify({ test: label, status: response.status, passed: true }));
}

const user = { email: "probe@example.test" };
await assertStatus("Function rejects anonymous requests with spoofed user context", 401, undefined, user);
await assertStatus("Function rejects malformed tokens", 401, "invalid-token");
const workloadToken = await acquireToken(resource);
await assertStatus("Function rejects missing ID token despite valid BFF workload", 401, workloadToken, user);
await assertStatus("Function rejects malformed ID token despite valid BFF workload", 401, workloadToken, user, "invalid-id-token");
const issuer = process.env.OKTA_ISSUER;
const spaClientId = process.env.OKTA_CLIENT_ID;
if (!issuer || !spaClientId) throw new Error("ID token probe policy is missing.");
const metadataResponse = await fetch(`${issuer}/.well-known/openid-configuration`, {
  redirect: "error", signal: AbortSignal.timeout(10000),
});
if (!metadataResponse.ok) throw new Error("Probe OIDC discovery failed.");
const metadata = await metadataResponse.json();
if (metadata.issuer !== issuer || typeof metadata.jwks_uri !== "string" ||
    new URL(metadata.jwks_uri).origin !== new URL(issuer).origin) throw new Error("Probe OIDC metadata is invalid.");
const keysResponse = await fetch(metadata.jwks_uri, { redirect: "error", signal: AbortSignal.timeout(10000) });
if (!keysResponse.ok) throw new Error("Probe JWKS retrieval failed.");
const publicKeys = await keysResponse.json();
const kid = publicKeys.keys?.find((key) => key.alg === "RS256" && typeof key.kid === "string")?.kid;
if (!kid) throw new Error("Probe found no Okta RS256 signing key.");
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
const unsigned = `${encode({ alg: "RS256", kid })}.${encode({
  iss: issuer, aud: spaClientId, sub: "probe-user", iat: now, exp: now + 120,
  nonce: "synthetic-probe-nonce", email: user.email,
})}`;
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const forged = `${unsigned}.${sign("RSA-SHA256", Buffer.from(unsigned), privateKey).toString("base64url")}`;
await assertStatus("Function rejects forged ID token using discovered Okta signing key", 401, workloadToken, user, forged);
await assertStatus(
  "Function rejects valid Entra token for wrong audience",
  401,
  await acquireToken("https://management.azure.com/"),
);
console.log("MANAGED_IDENTITY_PROBE_PASSED");
