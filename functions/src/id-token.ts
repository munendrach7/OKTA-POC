import { createRemoteJWKSet, errors, jwtVerify, type JWTVerifyGetKey } from "jose";
import { getBffUser } from "./caller.js";

export class IdTokenFailure extends Error {
  constructor(public readonly status: 401 | 503, public readonly reason = "verification_failed") {
    super(status === 401 ? "Invalid ID token context" : "ID token verification unavailable");
  }
}

export interface IdTokenClaims {
  iss: string;
  aud: string | string[];
  sub: string;
  iat: number;
  exp: number;
  email: string;
}

export function makeIdTokenVerifier(
  policy: { issuer: string; clientId: string },
  resolver?: JWTVerifyGetKey,
  request: typeof fetch = fetch,
) {
  const issuer = new URL(policy.issuer);
  if (issuer.protocol !== "https:" || issuer.username || issuer.password || issuer.search || issuer.hash ||
      issuer.href.replace(/\/$/, "") !== policy.issuer || !policy.clientId) {
    throw new IdTokenFailure(503);
  }
  let discovered: Promise<JWTVerifyGetKey> | undefined;
  let discoveredAt = 0;
  async function keys(): Promise<JWTVerifyGetKey> {
    if (resolver) return resolver;
    if (!discovered || Date.now() - discoveredAt >= 600_000) {
      discoveredAt = Date.now();
      discovered = (async () => {
        const response = await request(`${policy.issuer}/.well-known/openid-configuration`, {
          redirect: "error", signal: AbortSignal.timeout(5000),
        });
        if (!response.ok) throw new IdTokenFailure(503);
        const metadata: unknown = await response.json();
        if (typeof metadata !== "object" || metadata === null ||
            !("issuer" in metadata) || metadata.issuer !== policy.issuer ||
            !("jwks_uri" in metadata) || typeof metadata.jwks_uri !== "string") throw new IdTokenFailure(503);
        const uri = new URL(metadata.jwks_uri);
        if (uri.protocol !== "https:" || uri.origin !== issuer.origin || uri.username || uri.password ||
            uri.search || uri.hash) throw new IdTokenFailure(503);
        return createRemoteJWKSet(uri, { timeoutDuration: 5000, cacheMaxAge: 600_000 });
      })().catch((error: unknown) => { discovered = undefined; throw error; });
    }
    return discovered;
  }
  return async (token: string | null, expectedSubject: string | null): Promise<IdTokenClaims> => {
    if (!token || token.length > 16_384 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token) ||
        !expectedSubject || expectedSubject.length > 256) throw new IdTokenFailure(401, "missing_or_malformed_context");
    try {
      const { payload } = await jwtVerify(token, await keys(), {
        issuer: policy.issuer, audience: policy.clientId, algorithms: ["RS256"],
        requiredClaims: ["sub", "iat", "exp"],
      });
      const now = Math.floor(Date.now() / 1000);
      if (payload.sub !== expectedSubject) throw new IdTokenFailure(401, "subject_mismatch");
      if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat) ||
          typeof payload.exp !== "number" || !Number.isInteger(payload.exp) ||
          payload.iat > now + 30 || payload.iat < 0 || payload.iat >= payload.exp) {
        throw new IdTokenFailure(401, "invalid_timestamps");
      }
      // Refresh responses may omit nonce; matching the login nonce remains the SDK's responsibility.
      if (payload.nonce !== undefined && (typeof payload.nonce !== "string" || !payload.nonce)) {
        throw new IdTokenFailure(401, "invalid_nonce");
      }
      if (!getBffUser(typeof payload.email === "string" ? payload.email : null)) {
        throw new IdTokenFailure(401, "invalid_email");
      }
      if ((payload.azp !== undefined && payload.azp !== policy.clientId) ||
          (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== policy.clientId)) {
        throw new IdTokenFailure(401, "invalid_authorized_party");
      }
      if (typeof payload.email !== "string" || payload.aud === undefined) throw new IdTokenFailure(401);
      return { iss: policy.issuer, aud: payload.aud, sub: payload.sub, iat: payload.iat, exp: payload.exp, email: payload.email };
    } catch (error) {
      if (error instanceof IdTokenFailure) throw error;
      if (error instanceof errors.JOSEError && [
        "ERR_JWT_EXPIRED", "ERR_JWT_CLAIM_VALIDATION_FAILED", "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
        "ERR_JWS_INVALID", "ERR_JWT_INVALID", "ERR_JOSE_ALG_NOT_ALLOWED", "ERR_JWKS_NO_MATCHING_KEY",
      ].includes(error.code)) throw new IdTokenFailure(401, error.code);
      throw new IdTokenFailure(503);
    }
  };
}

let verifier: ReturnType<typeof makeIdTokenVerifier> | undefined;
export async function verifyFunctionIdToken(token: string | null, subject: string | null) {
  const issuer = process.env.OKTA_ISSUER;
  const clientId = process.env.OKTA_CLIENT_ID;
  if (!issuer || !clientId) throw new IdTokenFailure(503);
  verifier ??= makeIdTokenVerifier({ issuer, clientId });
  return verifier(token, subject);
}
