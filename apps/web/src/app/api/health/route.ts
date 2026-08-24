import { NextResponse } from "next/server";

/** Liveness/readiness probe. Unauthenticated by design (see middleware). */
export async function GET() {
  return NextResponse.json({
    status: "ok",
    service: "senseready-web",
    authEnforced: Boolean(process.env.SENSEREADY_API_KEY),
    time: new Date().toISOString(),
  });
}
