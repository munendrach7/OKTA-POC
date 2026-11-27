import { publicConfig } from "@/lib/server-config";

export const dynamic = "force-dynamic";
export function GET() {
  try {
    return Response.json(publicConfig(), { headers: { "Cache-Control": "no-store" } });
  } catch {
    return Response.json({ error: "Sign-in configuration unavailable" }, { status: 503 });
  }
}
