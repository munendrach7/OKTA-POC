import { app, type HttpRequest, type HttpResponseInit, type InvocationContext } from "@azure/functions";
import { getAuthorizedCaller } from "../caller.js";
import { IdTokenFailure, verifyFunctionIdToken } from "../id-token.js";

export async function profile(
  request: HttpRequest,
  context: InvocationContext,
  verifyId: typeof verifyFunctionIdToken = verifyFunctionIdToken,
): Promise<HttpResponseInit> {
  const caller = getAuthorizedCaller(request.headers.get("x-ms-client-principal"), {
    easyAuthEnforced: process.env.EASYAUTH_ENFORCED === "true",
    objectId: process.env.EXPECTED_CALLER_OBJECT_ID,
    clientId: process.env.EXPECTED_CALLER_CLIENT_ID,
    requiredRole: "Function.Invoke",
  });
  if (!caller) {
    context.warn("Function request rejected: unauthorized workload principal");
    return {
      status: 403,
      headers: { "Cache-Control": "no-store" },
      jsonBody: { error: "Caller not authorized" },
    };
  }
  // Trust the server-asserted subject only after workload authorization; the Function owns ID-token validation.
  let idTokenClaims;
  try {
    idTokenClaims = await verifyId(request.headers.get("x-okta-id-token"), request.headers.get("x-okta-user-id"));
  } catch (error) {
    const status = error instanceof IdTokenFailure ? error.status : 503;
    context.warn(`Function ID-token context verification failed: ${status}; reason=${error instanceof IdTokenFailure ? error.reason : "verification_unavailable"}`);
    return {
      status, headers: { "Cache-Control": "no-store" },
      jsonBody: {
        error: status === 401 ? "Invalid ID token context" : "ID token verification unavailable",
        code: status === 401 ? "id_token_invalid" : "authentication_unavailable",
      },
    };
  }
  return {
    status: 200,
    headers: { "Cache-Control": "no-store" },
    jsonBody: {
      service: "profile-function",
      message: "The BFF workload identity successfully called the protected Function.",
      caller,
      user: { email: idTokenClaims.email },
      idTokenClaims,
    },
  };
}

app.http("profile", {
  methods: ["GET"],
  authLevel: "anonymous",
  route: "profile",
  handler: profile,
});
