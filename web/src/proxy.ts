import { NextResponse, type NextRequest } from "next/server.js";
import { withOktaAuth } from "./lib/protected-route.ts";

const publicApiRoutes = new Set([
  "/api/health", "/api/config", "/api/okta-function/config",
  "/api/auth/csrf", "/api/auth/login", "/api/auth/callback", "/api/auth/refresh", "/api/auth/logout",
]);

export async function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const isDev = process.env.NODE_ENV === "development";
  const isCallback = request.nextUrl.pathname === "/login/callback";
  const oktaOrigin = process.env.OKTA_FUNCTION_ISSUER ? new URL(process.env.OKTA_FUNCTION_ISSUER).origin : "";
  const policy = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' 'nonce-${nonce}'`,
    `connect-src 'self' ${oktaOrigin}${isDev ? " ws://localhost:5173" : ""}`,
    `frame-src 'self' ${oktaOrigin}`,
    "img-src 'self' data: blob:", "font-src 'self'", "object-src 'none'",
    "base-uri 'none'", "form-action 'self'", `frame-ancestors '${isCallback ? "self" : "none"}'`,
    ...(!isDev ? ["upgrade-insecure-requests"] : []),
  ].join("; ");
  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", policy);
  const next = () => NextResponse.next({ request: { headers } });
  const path = request.nextUrl.pathname;
  let response: Response;
  if (!path.startsWith("/api/") || publicApiRoutes.has(path) || path === "/api/okta-function/profile") {
    response = next();
  } else {
    response = await withOktaAuth(async () => next(), [])(request);
  }
  response.headers.set("Content-Security-Policy", policy);
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("X-Frame-Options", isCallback ? "SAMEORIGIN" : "DENY");
  response.headers.set("Referrer-Policy", "no-referrer");
  response.headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  response.headers.set("Cache-Control", "no-store");
  if (!isDev) response.headers.set("Strict-Transport-Security", "max-age=31536000");
  return response;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico|.*\\.svg$).*)"],
};
