import { createRemoteJWKSet, errors, jwtVerify, type JWTVerifyGetKey } from "jose";

export class AuthFailure extends Error {
  public readonly status: 401 | 403 | 503;
  public readonly reason: string;
  constructor(status: 401 | 403 | 503, message: string, reason = "verification_failed") {
    super(message);
    this.status = status;
    this.reason = reason;
  }
}

export interface OktaPolicy {
  issuer: string;
  audience: string;
  clientId: string;
}

export interface VerifiedIdentity {
  subject: string;
  issuer: string;
  userId?: string;
}

function getKeys(policy: OktaPolicy, resolver?: JWTVerifyGetKey) {
  if (resolver) return resolver;
  const issuer = new URL(policy.issuer);
  if (issuer.protocol !== "https:" || issuer.username || issuer.password || issuer.search || issuer.hash ||
      !/^\/oauth2\/[^/]+$/.test(issuer.pathname) || !policy.clientId || !policy.audience) {
    throw new AuthFailure(503, "Invalid custom authorization server configuration");
  }
  let discovered: Promise<JWTVerifyGetKey> | undefined;
  let discoveredAt = 0;
  return async (...args: Parameters<JWTVerifyGetKey>) => {
    if (!discovered || Date.now() - discoveredAt >= 600_000) {
      discoveredAt = Date.now();
      discovered = (async () => {
        const response = await fetch(`${policy.issuer}/.well-known/openid-configuration`, {
          redirect: "error", signal: AbortSignal.timeout(5000),
        });
        if (!response.ok) throw new Error("OIDC discovery unavailable");
        const metadata: unknown = await response.json();
        if (typeof metadata !== "object" || metadata === null ||
            !("issuer" in metadata) || metadata.issuer !== policy.issuer ||
            !("jwks_uri" in metadata) || typeof metadata.jwks_uri !== "string") {
          throw new Error("Invalid OIDC metadata");
        }
        const uri = new URL(metadata.jwks_uri);
        if (uri.protocol !== "https:" || uri.origin !== issuer.origin || uri.username || uri.password ||
            uri.search || uri.hash) throw new Error("Invalid JWKS endpoint");
        return createRemoteJWKSet(uri, { timeoutDuration: 5000, cacheMaxAge: 600_000 });
      })().catch((error: unknown) => { discovered = undefined; throw error; });
    }
    return (await discovered)(...args);
  };
}

async function verifyJwt(token: string | null, issuer: string, audience: string, keys: JWTVerifyGetKey) {
  if (!token || token.length > 16_384 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) {
    throw new AuthFailure(401, "Invalid token", "malformed_token");
  }
  try {
    const { payload } = await jwtVerify(token, keys, {
      issuer, audience, algorithms: ["RS256"], requiredClaims: ["exp", "iat", "sub"],
    });
    if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat) || payload.iat < 0 ||
        typeof payload.exp !== "number" || !Number.isInteger(payload.exp) ||
        payload.iat > Math.floor(Date.now() / 1000) + 30 || payload.iat >= payload.exp) {
      throw new AuthFailure(401, "Invalid token timestamps", "invalid_timestamps");
    }
    return payload;
  } catch (error) {
    if (error instanceof AuthFailure) throw error;
    if (error instanceof errors.JOSEError && [
      "ERR_JWT_EXPIRED", "ERR_JWT_CLAIM_VALIDATION_FAILED", "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
      "ERR_JWS_INVALID", "ERR_JWT_INVALID", "ERR_JOSE_ALG_NOT_ALLOWED", "ERR_JWKS_NO_MATCHING_KEY",
    ].includes(error.code)) throw new AuthFailure(401, "Invalid token", error.code);
    throw new AuthFailure(503, "Authentication verification unavailable");
  }
}

export function makeVerifier(policy: OktaPolicy, resolver?: JWTVerifyGetKey) {
  const keys = getKeys(policy, resolver);
  return async (
    authorization: string | null,
    requiredScopes: readonly string[] = ["api.read"],
  ): Promise<VerifiedIdentity> => {
    const match = authorization?.match(/^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i);
    const payload = await verifyJwt(match?.[1] ?? null, policy.issuer, policy.audience, keys);
    if (typeof payload.sub !== "string" || payload.sub.length === 0 || payload.cid !== policy.clientId) {
      throw new AuthFailure(401, "Invalid access token");
    }
    const scopes = payload.scp;
    if (!Array.isArray(scopes) || !scopes.every((scope: unknown) => typeof scope === "string") ||
        !requiredScopes.every((scope) => scopes.includes(scope))) {
      throw new AuthFailure(403, "Required API permissions are missing");
    }
    if (payload.uid !== undefined && (typeof payload.uid !== "string" || !payload.uid)) {
      throw new AuthFailure(401, "Invalid access token user");
    }
    return { subject: payload.sub, issuer: policy.issuer, ...(typeof payload.uid === "string" ? { userId: payload.uid } : {}) };
  };
}

