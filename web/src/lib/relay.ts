import type { TokenCredential } from "@azure/core-auth";
import { getBearerTokenProvider } from "@azure/identity";
import { parseProfileResponse, type ProfileResponse } from "./profile-response.ts";

export interface FunctionUserContext {
  subject: string;
  idToken: string | null;
}

export class UpstreamFailure extends Error {}
export class FunctionIdTokenFailure extends UpstreamFailure {
  public readonly status: 401 | 503;
  constructor(status: 401 | 503) {
    super(status === 401 ? "Function rejected ID token context" : "Function ID token verification unavailable");
    this.status = status;
  }
}

export function createProfileRelay(
  config: { url: string; scope: string },
  credential: TokenCredential,
  request: typeof fetch = fetch,
) {
  const url = new URL(config.url);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash ||
      url.pathname !== "/api/profile") throw new UpstreamFailure("Invalid Function endpoint");
  if (!/^api:\/\/[0-9a-f-]+\/\.default$/i.test(config.scope)) throw new UpstreamFailure("Invalid Function token scope");
  const getToken = getBearerTokenProvider(credential, config.scope);
  return async (user: FunctionUserContext): Promise<ProfileResponse> => {
    const token = await getToken();
    const response = await request(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`, Accept: "application/json",
        "X-Okta-User-Id": user.subject,
        ...(user.idToken !== null ? { "X-Okta-Id-Token": user.idToken } : {}),
      },
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) {
      if (response.status === 401 || response.status === 503) {
        const body: unknown = await response.json();
        if (typeof body === "object" && body !== null && "code" in body &&
            body.code === (response.status === 401 ? "id_token_invalid" : "authentication_unavailable")) {
          throw new FunctionIdTokenFailure(response.status);
        }
      }
      throw new UpstreamFailure("Function call failed");
    }
    const profile = parseProfileResponse(await response.json());
    if (profile.idTokenClaims.sub !== user.subject) {
      throw new UpstreamFailure("Function user context mismatch");
    }
    return profile;
  };
}
