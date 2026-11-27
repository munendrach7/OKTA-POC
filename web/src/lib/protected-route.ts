import { AuthFailure, makeVerifier, type VerifiedIdentity } from "./okta-verifier.ts";
import { publicConfig, required } from "./server-config.ts";

type Verifier = ReturnType<typeof makeVerifier>;
type ProtectedHandler = (request: Request, identity: VerifiedIdentity) => Promise<Response>;
export type VerifiedAccessUser = VerifiedIdentity & { userId: string; idToken: string | null };
let verifier: Verifier | undefined;
const verifyAccessToken: Verifier = async (authorization, scopes) => {
  verifier ??= makeVerifier({ ...publicConfig(), audience: required("OKTA_AUDIENCE") });
  return verifier(authorization, scopes);
};

export function withOktaAuth(
  handler: ProtectedHandler,
  scopes: readonly string[] = ["api.read"],
  verify: Verifier = verifyAccessToken,
) {
  return async (request: Request): Promise<Response> => {
    let identity: VerifiedIdentity;
    try {
      identity = await verify(request.headers.get("authorization"), scopes);
    } catch (error) {
      const status = error instanceof AuthFailure ? error.status : 503;
      const headers: Record<string, string> = { "Cache-Control": "no-store" };
      if (status === 401) {
        headers["WWW-Authenticate"] = 'Bearer realm="api", error="invalid_token"';
      }

      if (status === 403) {
        headers["WWW-Authenticate"] = `Bearer error="insufficient_scope", scope="${scopes.join(" ")}"`;
      }
      if (status === 503) console.error("Okta authentication verification unavailable");
      else console.warn(`Okta request rejected: ${status}`);
      return Response.json({
        error: status === 503 ? "Authentication verification unavailable" :
          status === 403 ? `Required scope ${scopes.join(" ")} is missing` : "Invalid bearer token",
      }, { status, headers });
    }
    return handler(request, identity);
  };
}

export function withOktaAccessUser(
  handler: (request: Request, identity: VerifiedAccessUser) => Promise<Response>,
  scopes: readonly string[] = ["api.read"],
  verify: Verifier = verifyAccessToken,
) {
  return withOktaAuth(async (request, identity) => {
    const userId = identity.userId;
    if (!userId) {
      console.warn("Okta access token rejected: missing user identity");
      return Response.json({ error: "Access token has no user identity" }, {
        status: 401,
        headers: {
          "Cache-Control": "no-store",
          "WWW-Authenticate": 'Bearer realm="api", error="invalid_token"',
        },
      });
    }
    return handler(request, { ...identity, userId, idToken: request.headers.get("x-okta-id-token") });
  }, scopes, verify);
}
