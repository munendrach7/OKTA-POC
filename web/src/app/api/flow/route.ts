import { withOktaAuth } from "@/lib/protected-route";
import { withApiRateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const GET = withOktaAuth(withApiRateLimit(async () => Response.json(
  { authenticated: true },
  { headers: { "Cache-Control": "no-store" } },
)));
