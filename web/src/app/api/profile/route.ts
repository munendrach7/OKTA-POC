import { withOktaAccessUser, type VerifiedAccessUser } from "@/lib/protected-route";
import { callFunctionProfile } from "@/lib/function-client";
import { withApiRateLimit } from "@/lib/rate-limit";
import { FunctionIdTokenFailure } from "@/lib/relay";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const GET = withOktaAccessUser(withApiRateLimit<VerifiedAccessUser>(async (_request, identity) => {
  const headers: Record<string, string> = { "Cache-Control": "no-store" };
  try {
    const profile = await callFunctionProfile({ subject: identity.userId, idToken: identity.idToken });
    return Response.json(profile, { headers });
  } catch (error) {
    if (error instanceof FunctionIdTokenFailure) {
      console.warn(`Function ID-token validation failed: ${error.status}`);
      return Response.json({
        error: error.status === 401 ? "Function rejected ID token context" : "Function ID token verification unavailable",
        code: error.status === 401 ? "id_token_invalid" : "authentication_unavailable",
      }, { status: error.status, headers });
    }
    console.error("Protected Function service unavailable");
    return Response.json({ error: "Protected service unavailable" }, { status: 502, headers });
  }
}));
