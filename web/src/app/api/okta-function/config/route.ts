import { oktaFunctionConfig } from "@/lib/server-config";

export const dynamic = "force-dynamic";
export function GET() {
  try {
    return Response.json(oktaFunctionConfig(), { headers: { "Cache-Control": "no-store" } });
  } catch {
    console.error("Okta Function sign-in configuration unavailable");
    return Response.json({ error: "Okta Function sign-in configuration unavailable" }, {
      status: 503, headers: { "Cache-Control": "no-store" },
    });
  }
}
