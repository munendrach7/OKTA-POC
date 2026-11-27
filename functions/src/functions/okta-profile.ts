import { app, type HttpRequest, type HttpResponseInit, type InvocationContext } from "@azure/functions";
import { getAuthorizedOktaCaller } from "../caller.js";

export async function oktaProfile(request: HttpRequest, context: InvocationContext): Promise<HttpResponseInit> {
  const caller = getAuthorizedOktaCaller(request.headers.get("x-ms-client-principal"), {
    easyAuthEnforced: process.env.EASYAUTH_ENFORCED === "true",
    issuer: process.env.OKTA_ISSUER,
    audience: process.env.OKTA_AUDIENCE,
    clientId: process.env.EXPECTED_OKTA_CLIENT_ID,
  });
  if (!caller) {
    context.warn("Okta Function request rejected: unauthorized principal or scope");
    return {
      status: 403, headers: { "Cache-Control": "no-store" },
      jsonBody: { error: "Okta caller not authorized" },
    };
  }
  return {
    status: 200, headers: { "Cache-Control": "no-store" },
    jsonBody: {
      service: "okta-profile-function",
      message: "The Okta access token successfully called the Okta Easy Auth-protected Function.",
      caller,
    },
  };
}

app.http("oktaProfile", {
  methods: ["GET"], authLevel: "anonymous", route: "okta-profile", handler: oktaProfile,
});
