import { NextResponse, type NextRequest } from "next/server.js";
import { withOktaAuth } from "./lib/protected-route.ts";

const publicApiRoutes = new Set(["/api/health", "/api/config", "/api/okta-function/config"]);
const authenticate = withOktaAuth(async () => NextResponse.next(), []);

export function proxy(request: NextRequest) {
  if (publicApiRoutes.has(request.nextUrl.pathname)) {
    return NextResponse.next();
  }
  // Only this fixed-destination relay delegates authentication to Function App Easy Auth.
  if (request.nextUrl.pathname === "/api/okta-function/profile") {
    return NextResponse.next();
  }
  return authenticate(request);
}

export const config = {
  matcher: ["/api/:path*"],
};
