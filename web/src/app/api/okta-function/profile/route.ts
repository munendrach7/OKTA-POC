import { callOktaFunctionProfile, createOktaFunctionHandler } from "@/lib/okta-function-relay";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const GET = createOktaFunctionHandler(callOktaFunctionProfile);
