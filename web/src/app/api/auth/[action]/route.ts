import type { NextRequest } from "next/server";
import { createHybridAuthHandler } from "@/lib/hybrid-auth-server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
const handle = createHybridAuthHandler();

async function dispatch(request: NextRequest, context: { params: Promise<{ action: string }> }) {
  return handle(request, (await context.params).action);
}

export { dispatch as GET, dispatch as POST };
