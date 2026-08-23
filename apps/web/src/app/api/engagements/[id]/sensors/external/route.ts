import { NextResponse } from "next/server";
import { ingestExternalPayload } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    const body = (await request.json()) as { filePath?: string; payload?: unknown };
    const findings = ingestExternalPayload({
      engagementId: id,
      filePath: body.filePath,
      payload: body.payload,
    });
    return NextResponse.json({ findings });
  } catch (error) {
    return jsonError(error);
  }
}
