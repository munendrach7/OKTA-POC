"use client";

import type { OktaAuth } from "@okta/okta-auth-js";

interface RenewableSession {
  tokenManager: Pick<OktaAuth["tokenManager"], "getTokens" | "hasExpired" | "renew">;
}
export class SignInRequired extends Error {
  constructor() { super("Your sign-in session could not be renewed. Please sign in again."); }
}
export async function fetchProtectedProfile(auth: RenewableSession, request: typeof fetch = fetch): Promise<Response> {
  const manager = auth.tokenManager;
  let tokens = await manager.getTokens();
  if (!tokens.accessToken || !tokens.idToken ||
      manager.hasExpired(tokens.accessToken) || manager.hasExpired(tokens.idToken)) {
    try {
      await manager.renew("accessToken");
    } catch {
      console.warn("Okta profile token renewal failed");
      throw new SignInRequired();
    }
    tokens = await manager.getTokens();
  }
  if (!tokens.accessToken || !tokens.idToken ||
      manager.hasExpired(tokens.accessToken) || manager.hasExpired(tokens.idToken)) {
    console.warn("Okta profile session has no valid token pair");
    throw new SignInRequired();
  }
  return request("/api/profile", {
    headers: { Authorization: `Bearer ${tokens.accessToken.accessToken}`, "X-Okta-Id-Token": tokens.idToken.idToken }, cache: "no-store",
  });
}

export async function fetchOktaFunctionProfile(auth: RenewableSession, request: typeof fetch = fetch): Promise<Response> {
  const manager = auth.tokenManager;
  let token = (await manager.getTokens()).accessToken;
  if (!token || manager.hasExpired(token)) {
    try {
      await manager.renew("accessToken");
    } catch {
      console.warn("Okta Function access-token renewal failed");
      throw new SignInRequired();
    }
    token = (await manager.getTokens()).accessToken;
  }
  if (!token || manager.hasExpired(token)) {
    console.warn("Okta Function session has no valid access token");
    throw new SignInRequired();
  }
  return request("/api/okta-function/profile", {
    headers: { Authorization: `Bearer ${token.accessToken}` }, cache: "no-store",
  });
}

export async function profileErrorMessage(response: Response): Promise<string> {
  if (response.status === 429) {
    const retryAfter = response.headers.get("Retry-After");
    return retryAfter && /^\d+$/.test(retryAfter) ?
      `Rate limit reached. Try again in ${retryAfter} seconds.` : "Rate limit reached. Please wait before trying again.";
  }
  if (response.status === 401) {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null && "code" in body && body.code === "id_token_invalid") {
      return "Your ID token could not be verified. Please sign in again.";
    }
    return "Your access token was rejected. Please sign in again.";
  }
  if (response.status === 403) return "Your token needs the api.read scope.";
  return "The protected service is unavailable.";
}
