import { NextResponse } from "next/server";
import { exportEngagement } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    const body = (await request.json().catch(() => ({}))) as { dryRun?: boolean };
    const result = await exportEngagement(id, body.dryRun !== false);
    return NextResponse.json(result);
  } catch (error) {
    return jsonError(error);
  }
}
