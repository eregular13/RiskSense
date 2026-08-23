import { NextResponse } from "next/server";
import { collectOnion } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    const body = (await request.json().catch(() => ({}))) as { query?: string };
    const result = await collectOnion({ engagementId: id, query: body.query });
    return NextResponse.json(result);
  } catch (error) {
    return jsonError(error);
  }
}
