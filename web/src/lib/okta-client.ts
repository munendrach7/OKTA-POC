"use client";
import { OktaAuth, type OktaAuthOptions } from "@okta/okta-auth-js";
import { safeReturnPath } from "./redirect.ts";

export const oktaFunctionStatePrefix = "okta-function.";
export const oktaCookieOptions = {
  cookies: { secure: true, sameSite: "lax", sessionCookie: true },
  tokenManager: { storage: "cookie", autoRenew: true },
  services: { autoRenew: true },
  storageManager: {
    token: {
      storageType: "cookie",
      storageTypes: [],
      useSeparateCookies: true,
    },
  },
} satisfies Partial<OktaAuthOptions>;
export const oktaFunctionOptions = {
  ...oktaCookieOptions,
  tokenManager: { ...oktaCookieOptions.tokenManager, storageKey: "okta-function-tokens" },
  // SDK storage sections replace defaults, so namespaced keys must retain storageTypes.
  storageManager: {
    ...oktaCookieOptions.storageManager,
    transaction: {
      storageKey: "okta-function-transaction",
      storageTypes: ["sessionStorage", "localStorage", "cookie"],
    },
    "shared-transaction": {
      storageKey: "okta-function-shared-transaction", storageTypes: ["localStorage"],
    },
    "original-uri": {
      storageKey: "okta-function-original-uri", storageTypes: ["localStorage"],
    },
  },
  services: {
    ...oktaCookieOptions.services,
    syncChannelName: "okta-function-sync",
    electionChannelName: "okta-function-election",
  },
} satisfies Partial<OktaAuthOptions>;
let instance: Promise<OktaAuth> | undefined;
let functionInstance: Promise<OktaAuth> | undefined;

async function createClient(configUrl: string, scopes: string[], options: Partial<OktaAuthOptions> = {}) {
  const response = await fetch(configUrl, { cache: "no-store" });
  if (!response.ok) throw new Error("Sign-in configuration unavailable");
  const config: unknown = await response.json();
  if (typeof config !== "object" || config === null ||
      !("issuer" in config) || typeof config.issuer !== "string" ||
      !("clientId" in config) || typeof config.clientId !== "string") {
    throw new Error("Invalid sign-in configuration");
  }
  return new OktaAuth({
    issuer: config.issuer,
    clientId: config.clientId,
    redirectUri: `${window.location.origin}/login/callback`,
    postLogoutRedirectUri: window.location.origin,
    scopes,
    pkce: true,
    restoreOriginalUri: async (_auth, originalUri) => {
      window.location.replace(safeReturnPath(originalUri, window.location.origin));
    },
    ...oktaCookieOptions,
    ...options,
  });
}

export function getOkta(): Promise<OktaAuth> {
  return instance ??= createClient("/api/config", ["openid", "profile", "email", "offline_access", "api.read"]).catch((error: unknown) => {
    instance = undefined;
    throw error;
  });
}

export function getOktaFunction(): Promise<OktaAuth> {
  return functionInstance ??= createClient("/api/okta-function/config", ["openid", "profile", "email", "pocbackendapi"], oktaFunctionOptions).catch((error: unknown) => {
    functionInstance = undefined;
    throw error;
  });
}

export async function signInForOktaFunction() {
  const okta = await getOktaFunction();
  await okta.signInWithRedirect({
    originalUri: "/okta-function",
    state: `${oktaFunctionStatePrefix}${crypto.randomUUID()}`,
  });
}
