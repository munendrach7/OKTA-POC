"use client";

import { decodeJwt } from "jose";
import type { AbstractToken, AuthState, Token, Tokens } from "@okta/okta-auth-js";
import { safeReturnPath } from "./redirect.ts";

export interface BrowserAuth {
  start(): Promise<void>;
  signInWithRedirect(options?: { originalUri?: string }): Promise<void>;
  signOut(): Promise<unknown>;
  getOrRenewAccessToken(): Promise<string | null | undefined>;
  authStateManager: {
    subscribe(handler: (state: AuthState) => void): void;
    unsubscribe(handler?: (state: AuthState) => void): void;
    getAuthState(): AuthState | null;
  };
  tokenManager: {
    getTokens(): Promise<Tokens>;
    hasExpired(token: AbstractToken): boolean;
    renew(key: string): Promise<Token | undefined>;
    on(event: "error", handler: () => void): void;
    off(event: "error", handler: () => void): void;
  };
}

class SessionRequestError extends Error {
  readonly status: number;
  constructor(status: number) {
    super(status === 401 ? "Please sign in again." : "Authentication is temporarily unavailable. Please retry.");
    this.status = status;
  }
}

export function parseMemoryTokens(value: unknown): Tokens {
  if (typeof value !== "object" || value === null ||
      !("accessToken" in value) || typeof value.accessToken !== "string" ||
      !("idToken" in value) || typeof value.idToken !== "string" ||
      !("expiresAt" in value) || typeof value.expiresAt !== "number" || !Number.isInteger(value.expiresAt) ||
      !("issuer" in value) || typeof value.issuer !== "string" ||
      !("clientId" in value) || typeof value.clientId !== "string" ||
      "refreshToken" in value || "refresh_token" in value) throw new Error("Invalid in-memory session response");
  const claims = decodeJwt(value.idToken);
  if (typeof claims.sub !== "string" || typeof claims.exp !== "number" ||
      claims.iss !== value.issuer || !(claims.aud === value.clientId || Array.isArray(claims.aud) && claims.aud.includes(value.clientId))) {
    throw new Error("Invalid in-memory ID token context");
  }
  const authorizeUrl = `${value.issuer}/v1/authorize`;
  const scopes = ["openid", "profile", "email", "offline_access", "api.read"];
  return {
    accessToken: {
      accessToken: value.accessToken, expiresAt: value.expiresAt, tokenType: "Bearer",
      authorizeUrl, userinfoUrl: `${value.issuer}/v1/userinfo`, scopes,
    },
    idToken: {
      idToken: value.idToken, expiresAt: Math.min(value.expiresAt, claims.exp),
      issuer: value.issuer, clientId: value.clientId, authorizeUrl, scopes,
      claims: {
        sub: claims.sub,
        ...(typeof claims.name === "string" ? { name: claims.name } : {}),
        ...(typeof claims.email === "string" ? { email: claims.email } : {}),
      },
    },
  };
}

interface ClientDependencies {
  request?: typeof fetch;
  exclusive?: <T>(action: () => Promise<T>) => Promise<T>;
}

export class HybridAuthClient implements BrowserAuth {
  private tokens: Tokens = {};
  private state: AuthState | null = null;
  private listeners = new Set<(state: AuthState) => void>();
  private errorListeners = new Set<() => void>();
  private csrfToken: string | undefined;
  private pendingRefresh: Promise<Token | undefined> | undefined;
  private starting: Promise<void> | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private logoutChannel: BroadcastChannel | undefined;
  private generation = 0;
  private readonly request: typeof fetch;
  private readonly exclusive: <T>(action: () => Promise<T>) => Promise<T>;

  constructor(dependencies: ClientDependencies = {}) {
    this.request = dependencies.request ?? globalThis.fetch.bind(globalThis);
    this.exclusive = dependencies.exclusive ?? (async (action) => {
      if (!navigator.locks) throw new Error("This sign-in flow requires browser Web Locks support.");
      return navigator.locks.request("entra-refresh-session", action);
    });
  }

  authStateManager = {
    subscribe: (handler: (state: AuthState) => void) => { this.listeners.add(handler); },
    unsubscribe: (handler?: (state: AuthState) => void) => {
      if (handler) this.listeners.delete(handler); else this.listeners.clear();
    },
    getAuthState: () => this.state,
  };

  tokenManager = {
    getTokens: async () => ({ ...this.tokens }),
    hasExpired: (token: AbstractToken) => token.expiresAt <= Math.floor(Date.now() / 1000) + 30,
    renew: async (key: string) => {
      if (key !== "accessToken") throw new Error("The hybrid session renews the token pair through accessToken");
      return this.refresh();
    },
    on: (_event: "error", handler: () => void) => { this.errorListeners.add(handler); },
    off: (_event: "error", handler: () => void) => { this.errorListeners.delete(handler); },
  };

  private publish(tokens: Tokens) {
    this.tokens = tokens;
    this.state = { ...tokens, isAuthenticated: !!tokens.accessToken && !!tokens.idToken };
    for (const listener of this.listeners) listener(this.state);
    clearTimeout(this.timer);
    if (tokens.accessToken && tokens.idToken) {
      const expiry = Math.min(tokens.accessToken.expiresAt, tokens.idToken.expiresAt);
      this.timer = setTimeout(() => { void this.backgroundRefresh(); }, Math.max(1000, (expiry - 30) * 1000 - Date.now()));
    }
  }

  private async backgroundRefresh() {
    try { await this.refresh(); } catch {
      console.warn("Entra background session renewal failed; retrying while the session remains active");
      if (this.state?.isAuthenticated) this.timer = setTimeout(() => { void this.backgroundRefresh(); }, 15_000);
    }
  }

  private async csrf() {
    if (this.csrfToken) return this.csrfToken;
    const response = await this.request("/api/auth/csrf", {
      credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) throw new SessionRequestError(response.status);
    const body: unknown = await response.json();
    if (typeof body !== "object" || body === null || !("csrfToken" in body) || typeof body.csrfToken !== "string") {
      throw new Error("Invalid CSRF response");
    }
    return this.csrfToken = body.csrfToken;
  }

  private async post(action: string, body: Record<string, unknown> = {}) {
    const response = await this.request(`/api/auth/${action}`, {
      method: "POST", credentials: "same-origin", cache: "no-store",
      signal: AbortSignal.timeout(15_000),
      headers: { "Content-Type": "application/json", "X-CSRF-Token": await this.csrf() },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      if (response.status === 401 || response.status === 403) this.csrfToken = undefined;
      throw new SessionRequestError(response.status);
    }
    return response;
  }

  private refresh(): Promise<Token | undefined> {
    return this.pendingRefresh ??= this.exclusive(async () => {
      const generation = this.generation;
      const hadSession = !!this.tokens.accessToken;
      try {
        const tokens = parseMemoryTokens(await (await this.post("refresh")).json());
        if (generation !== this.generation) return undefined;
        this.publish(tokens);
        return tokens.accessToken;
      } catch (error) {
        if (error instanceof SessionRequestError && error.status === 401) this.publish({});
        if (hadSession || !(error instanceof SessionRequestError && error.status === 401)) {
          console.warn("Entra browser session renewal failed");
          for (const listener of this.errorListeners) listener();
        }
        throw error;
      }
    }).finally(() => { this.pendingRefresh = undefined; });
  }

  async start() {
    return this.starting ??= (async () => {
      if (typeof window !== "undefined" && typeof BroadcastChannel !== "undefined" && !this.logoutChannel) {
        this.logoutChannel = new BroadcastChannel("entra-session-events");
        this.logoutChannel.onmessage = (event: MessageEvent<unknown>) => {
          if (typeof event.data === "object" && event.data !== null && "type" in event.data && event.data.type === "logout") {
            this.generation++;
            this.csrfToken = undefined;
            this.starting = undefined;
            this.publish({});
          }
        };
      }
      this.clearLegacyTokens();
      if (this.tokens.accessToken && !this.tokenManager.hasExpired(this.tokens.accessToken)) return;
      try { await this.refresh(); } catch (error) {
        if (!(error instanceof SessionRequestError && error.status === 401)) throw error;
      }
    })().catch((error: unknown) => { this.starting = undefined; throw error; });
  }

  async getOrRenewAccessToken() {
    if (!this.tokens.accessToken || this.tokenManager.hasExpired(this.tokens.accessToken)) await this.refresh();
    return this.tokens.accessToken?.accessToken;
  }

  async signInWithRedirect(options: { originalUri?: string } = {}) {
    const response: unknown = await (await this.post("login", { returnPath: options.originalUri ?? "/" })).json();
    if (typeof response !== "object" || response === null ||
        !("authorizationUrl" in response) || typeof response.authorizationUrl !== "string" ||
        new URL(response.authorizationUrl).protocol !== "https:") throw new Error("Invalid authorization redirect");
    window.location.assign(response.authorizationUrl);
  }

  async completeLogin(code: string, state: string, authorizationIssuer?: string) {
    return this.exclusive(async () => {
      const response: unknown = await (await this.post("callback", { code, state, iss: authorizationIssuer })).json();
      const tokens = parseMemoryTokens(response);
      this.clearLegacyTokens();
      this.publish(tokens);
      return safeReturnPath(
        typeof response === "object" && response !== null && "returnPath" in response && typeof response.returnPath === "string" ?
          response.returnPath : undefined,
        window.location.origin,
      );
    });
  }

  async signOut() {
    await this.exclusive(async () => {
      try { await this.post("logout"); } catch (error) {
        if (!(error instanceof SessionRequestError && error.status === 401)) throw error;
        console.warn("Expired Entra session cleared during logout");
      }
      this.generation++;
      this.csrfToken = undefined;
      this.starting = undefined;
      this.publish({});
      this.logoutChannel?.postMessage({ type: "logout" });
    });
  }

  private clearLegacyTokens() {
    if (typeof window === "undefined") return;
    try {
      localStorage.removeItem("okta-token-storage");
      sessionStorage.removeItem("okta-token-storage");
    } catch { console.warn("Legacy Entra token storage could not be cleared"); }
    for (const suffix of ["", "_accessToken", "_idToken", "_refreshToken"]) {
      document.cookie = `okta-token-storage${suffix}=; Path=/; Max-Age=0; SameSite=Lax${location.protocol === "https:" ? "; Secure" : ""}`;
    }
  }
}
