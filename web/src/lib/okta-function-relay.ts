import { parseOktaFunctionProfile, type OktaFunctionProfile } from "./profile-response.ts";
import { required } from "./server-config.ts";
import { UpstreamFailure } from "./relay.ts";
import { withApiRateLimit, type createRateLimiter } from "./rate-limit.ts";

type FunctionResult =
  | { status: 200; profile: OktaFunctionProfile }
  | { status: 401 | 403; challenge: string | null };

export function createOktaFunctionRelay(
  config: { url: string },
  request: typeof fetch = fetch,
) {
  const url = new URL(config.url);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash ||
      url.pathname !== "/api/okta-profile") throw new UpstreamFailure("Invalid Okta Function endpoint");
  return async (authorization: string | null): Promise<FunctionResult> => {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (authorization !== null) headers.Authorization = authorization;
    const response = await request(url, {
      method: "GET",
      headers,
      redirect: "error", cache: "no-store", signal: AbortSignal.timeout(10_000),
    });
    if (response.status === 401 || response.status === 403) {
      return { status: response.status, challenge: response.headers.get("WWW-Authenticate") };
    }
    if (!response.ok) throw new UpstreamFailure("Okta Function call failed");
    return { status: 200, profile: parseOktaFunctionProfile(await response.json()) };
  };
}

let relay: ReturnType<typeof createOktaFunctionRelay> | undefined;
export function callOktaFunctionProfile(authorization: string | null) {
  relay ??= createOktaFunctionRelay({ url: required("OKTA_FUNCTION_API_URL") });
  return relay(authorization);
}

export function createOktaFunctionHandler(
  invoke: ReturnType<typeof createOktaFunctionRelay>,
  limiter?: ReturnType<typeof createRateLimiter>,
) {
  const respond = withApiRateLimit(async (
    _request: Request,
    identity: { issuer: string; subject: string; profile: OktaFunctionProfile },
  ) => Response.json(identity.profile, { headers: { "Cache-Control": "no-store" } }), limiter);
  return async (request: Request): Promise<Response> => {
    let result: FunctionResult;
    try {
      result = await invoke(request.headers.get("authorization"));
    } catch {
      console.error("Okta Function service unavailable");
      return Response.json({ error: "Okta Function service unavailable.", code: "function_unavailable" }, {
        status: 502, headers: { "Cache-Control": "no-store" },
      });
    }
    if (result.status !== 200) {
      console.warn(`Okta Function authentication rejected: ${result.status}`);
      const headers: Record<string, string> = { "Cache-Control": "no-store" };
      if (result.challenge) headers["WWW-Authenticate"] = result.challenge;
      return Response.json({
        error: "The Function authentication layer rejected the request.", code: "function_auth_rejected",
      }, { status: result.status, headers });
    }
    // Identity is available only after the Function authenticates and returns its caller.
    return respond(request, {
      issuer: result.profile.caller.issuer, subject: result.profile.caller.subject, profile: result.profile,
    });
  };
}
