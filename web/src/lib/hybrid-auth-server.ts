import { randomBytes, timingSafeEqual } from "node:crypto";
import { EncryptJWT, errors as joseErrors, jwtDecrypt, type JWTPayload } from "jose";
import * as oidc from "openid-client";
import { NextRequest, NextResponse } from "next/server.js";
import { publicConfig, required } from "./server-config.ts";
import { safeReturnPath } from "./redirect.ts";

const sessionSeconds = 8 * 60 * 60;
const scopes = "openid profile email offline_access api.read";
const actions = new Set(["csrf", "login", "callback", "refresh", "logout"]);
type CookieKind = "csrf" | "transaction" | "refresh";
type Grant = Pick<Awaited<ReturnType<typeof oidc.refreshTokenGrant>>,
  "access_token" | "id_token" | "refresh_token" | "expires_in" | "token_type" | "claims">;

class AuthRequestFailure extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string) { super(code); this.status = status; this.code = code; }
}

export function authOrigin() {
  const url = new URL(required("APP_ORIGIN"));
  if (url.origin !== required("APP_ORIGIN") ||
      (url.protocol !== "https:" && !(process.env.NODE_ENV !== "production" && url.origin === "http://localhost:5173"))) {
    throw new Error("APP_ORIGIN must be the exact HTTPS application origin");
  }
  return url.origin;
}

function cookieName(kind: CookieKind) {
  return `${authOrigin().startsWith("https:") ? "__Host-" : ""}entra-${kind}`;
}

function encryptionKey() {
  const encoded = required("AUTH_COOKIE_KEY");
  const key = Buffer.from(encoded, "base64url");
  if (key.length !== 32 || key.toString("base64url") !== encoded) throw new Error("AUTH_COOKIE_KEY must be 32 random base64url bytes");
  return key;
}

async function seal(kind: CookieKind, payload: JWTPayload, expiresAt: number) {
  return new EncryptJWT(payload).setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuer(authOrigin()).setAudience(`entra-${kind}`).setIssuedAt().setExpirationTime(expiresAt)
    .encrypt(encryptionKey());
}

async function readCookie(request: NextRequest, kind: CookieKind): Promise<JWTPayload | undefined> {
  const value = request.cookies.get(cookieName(kind))?.value;
  if (!value) return undefined;
  try {
    return (await jwtDecrypt(value, encryptionKey(), {
      issuer: authOrigin(), audience: `entra-${kind}`,
      keyManagementAlgorithms: ["dir"], contentEncryptionAlgorithms: ["A256GCM"],
    })).payload;
  } catch (error) {
    if (!(error instanceof joseErrors.JOSEError)) throw error;
    throw new AuthRequestFailure(401, "session_invalid");
  }
}

async function setCookie(response: NextResponse, kind: CookieKind, payload: JWTPayload, expiresAt: number) {
  const value = await seal(kind, payload, expiresAt);
  if (Buffer.byteLength(`${cookieName(kind)}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax`) > 4000) {
    throw new AuthRequestFailure(502, "refresh_cookie_too_large");
  }
  response.cookies.set(cookieName(kind), value, {
    httpOnly: true, secure: authOrigin().startsWith("https:"), sameSite: "lax", path: "/",
    ...(kind === "transaction" ? { maxAge: 600 } : {}),
  });
}

function clearCookie(response: NextResponse, kind: CookieKind) {
  response.cookies.set(cookieName(kind), "", {
    httpOnly: true, secure: authOrigin().startsWith("https:"), sameSite: "lax", path: "/", maxAge: 0,
  });
}

function sameOrigin(request: NextRequest, requiredOrigin: boolean) {
  const origin = request.headers.get("origin");
  const site = request.headers.get("sec-fetch-site");
  if ((requiredOrigin || origin !== null) && origin !== authOrigin() ||
      site !== null && site !== "same-origin" && site !== "none") {
    throw new AuthRequestFailure(403, "origin_rejected");
  }
}

async function requireCsrf(request: NextRequest) {
  sameOrigin(request, true);
  if (request.headers.get("content-type") !== "application/json" ||
      Number(request.headers.get("content-length") ?? 0) > 8192) {
    throw new AuthRequestFailure(400, "invalid_request");
  }
  const cookie = await readCookie(request, "csrf");
  const token = request.headers.get("x-csrf-token");
  if (typeof cookie?.token !== "string" || !token || !/^[A-Za-z0-9_-]{43}$/.test(token) || token.length !== cookie.token.length ||
      !timingSafeEqual(Buffer.from(token), Buffer.from(cookie.token))) {
    throw new AuthRequestFailure(403, "csrf_rejected");
  }
}

async function jsonBody(request: NextRequest): Promise<Record<string, unknown>> {
  const reader = request.body?.getReader();
  if (!reader) throw new AuthRequestFailure(400, "invalid_request");
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    length += chunk.value.byteLength;
    if (length > 8192) {
      await reader.cancel();
      throw new AuthRequestFailure(400, "invalid_request");
    }
    chunks.push(chunk.value);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  let body: unknown;
  try { body = JSON.parse(text); } catch { throw new AuthRequestFailure(400, "invalid_request"); }
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw new AuthRequestFailure(400, "invalid_request");
  return Object.fromEntries(Object.entries(body));
}

let configuration: Promise<oidc.Configuration> | undefined;
async function getConfiguration() {
  return configuration ??= (async () => {
    const config = publicConfig();
    const discovered = await oidc.discovery(new URL(config.issuer), config.clientId, {
      token_endpoint_auth_method: "none", id_token_signed_response_alg: "RS256",
    }, oidc.None(), { timeout: 10 });
    const metadata = discovered.serverMetadata();
    for (const endpoint of [metadata.authorization_endpoint, metadata.token_endpoint, metadata.jwks_uri, metadata.revocation_endpoint]) {
      if (!endpoint) throw new Error("Required Okta endpoint is missing");
      const url = new URL(endpoint);
      if (url.protocol !== "https:" || url.origin !== new URL(config.issuer).origin ||
          url.username || url.password || url.hash) throw new Error("Untrusted Okta endpoint");
    }
    oidc.enableNonRepudiationChecks(discovered);
    return discovered;
  })().catch((error: unknown) => { configuration = undefined; throw error; });
}

function tokenResult(tokens: Grant, expectedSubject?: string) {
  const claims = tokens.claims();
  const expiresIn = tokens.expires_in;
  if (!tokens.id_token || !claims || !Number.isInteger(expiresIn) || !expiresIn || expiresIn <= 0 ||
      tokens.token_type.toLowerCase() !== "bearer" ||
      (expectedSubject !== undefined && claims.sub !== expectedSubject)) {
    throw new AuthRequestFailure(401, "token_response_invalid");
  }
  const config = publicConfig();
  return {
    accessToken: tokens.access_token, idToken: tokens.id_token,
    expiresAt: Math.min(Math.floor(Date.now() / 1000) + expiresIn, claims.exp),
    issuer: config.issuer, clientId: config.clientId,
  };
}

export function createHybridAuthHandler(dependencies: { configuration?: () => Promise<oidc.Configuration> } = {}) {
  const configurationForRequest = dependencies.configuration ?? getConfiguration;
  return async (request: NextRequest, action: string): Promise<NextResponse> => {
    const now = Math.floor(Date.now() / 1000);
    try {
      authOrigin();
      encryptionKey();
      if (!actions.has(action)) throw new AuthRequestFailure(404, "not_found");
      if (request.method === "GET" && action === "csrf") {
        sameOrigin(request, false);
        const existing = await readCookie(request, "csrf");
        const token = typeof existing?.token === "string" ? existing.token : randomBytes(32).toString("base64url");
        const response = NextResponse.json({ csrfToken: token });
        if (!existing) await setCookie(response, "csrf", { token }, now + sessionSeconds);
        response.headers.set("Cache-Control", "no-store");
        return response;
      }
      if (request.method !== "POST" || action === "csrf") throw new AuthRequestFailure(405, "method_not_allowed");
      await requireCsrf(request);
      const body = await jsonBody(request);
      if (action === "login") {
        const config = await configurationForRequest();
        const verifier = oidc.randomPKCECodeVerifier();
        const state = oidc.randomState();
        const nonce = oidc.randomNonce();
        const returnPath = safeReturnPath(typeof body.returnPath === "string" ? body.returnPath : undefined, authOrigin());
        const authorization = oidc.buildAuthorizationUrl(config, {
          response_type: "code", response_mode: "query", redirect_uri: `${authOrigin()}/login/callback`,
          scope: scopes, state, nonce, code_challenge_method: "S256",
          code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        });
        const response = NextResponse.json({ authorizationUrl: authorization.href });
        await setCookie(response, "transaction", { verifier, state, nonce, returnPath }, now + 600);
        response.headers.set("Cache-Control", "no-store");
        return response;
      }
      if (action === "callback") {
        const transaction = await readCookie(request, "transaction");
        if (!transaction || typeof transaction.verifier !== "string" || typeof transaction.state !== "string" ||
            typeof transaction.nonce !== "string" || typeof body.code !== "string" || body.code.length > 4096 ||
            body.state !== transaction.state) throw new AuthRequestFailure(401, "login_transaction_invalid");
        const callback = new URL("/login/callback", authOrigin());
        callback.searchParams.set("code", body.code);
        callback.searchParams.set("state", transaction.state);
        if (typeof body.iss === "string") callback.searchParams.set("iss", body.iss);
        const tokens = await oidc.authorizationCodeGrant(await configurationForRequest(), callback, {
          pkceCodeVerifier: transaction.verifier, expectedState: transaction.state,
          expectedNonce: transaction.nonce, idTokenExpected: true,
        });
        const result = tokenResult(tokens);
        if (!tokens.refresh_token) throw new AuthRequestFailure(401, "refresh_token_required");
        const response = NextResponse.json({
          ...result, returnPath: safeReturnPath(typeof transaction.returnPath === "string" ? transaction.returnPath : undefined, authOrigin()),
        });
        await setCookie(response, "refresh", { token: tokens.refresh_token, subject: tokens.claims()!.sub }, now + sessionSeconds);
        clearCookie(response, "transaction");
        response.headers.set("Cache-Control", "no-store");
        return response;
      }
      const refresh = await readCookie(request, "refresh");
      if (action === "logout") {
        if (typeof refresh?.token === "string") {
          await oidc.tokenRevocation(await configurationForRequest(), refresh.token, { token_type_hint: "refresh_token" });
        }
        const response = new NextResponse(null, { status: 204 });
        clearCookie(response, "refresh");
        clearCookie(response, "transaction");
        clearCookie(response, "csrf");
        response.headers.set("Cache-Control", "no-store");
        return response;
      }
      if (typeof refresh?.token !== "string" || typeof refresh.subject !== "string" || typeof refresh.exp !== "number") {
        throw new AuthRequestFailure(401, "sign_in_required");
      }
      const tokens = await oidc.refreshTokenGrant(await configurationForRequest(), refresh.token);
      const response = NextResponse.json(tokenResult(tokens, refresh.subject));
      await setCookie(response, "refresh", { token: tokens.refresh_token ?? refresh.token, subject: refresh.subject }, refresh.exp);
      response.headers.set("Cache-Control", "no-store");
      return response;
    } catch (error) {
      const rejectedGrant = error instanceof oidc.ResponseBodyError &&
        ["invalid_grant", "invalid_token", "access_denied"].includes(error.error);
      const invalidClaims = error instanceof oidc.ClientError &&
        ["OAUTH_JWT_TIMESTAMP_CHECK_FAILED", "OAUTH_JWT_CLAIM_COMPARISON_FAILED"].includes(error.code ?? "");
      const status = error instanceof AuthRequestFailure ? error.status : rejectedGrant || invalidClaims ? 401 : 503;
      const code = error instanceof AuthRequestFailure ? error.code : rejectedGrant ? "sign_in_required" :
        invalidClaims ? "token_response_invalid" : "authentication_unavailable";
      console.warn(`Entra browser authentication rejected: ${code}`);
      const response = NextResponse.json({ error: code }, { status, headers: { "Cache-Control": "no-store" } });
      if (status === 401) {
        clearCookie(response, "refresh");
        clearCookie(response, "transaction");
        if (action === "csrf" || code === "session_invalid") clearCookie(response, "csrf");
      }
      return response;
    }
  };
}
