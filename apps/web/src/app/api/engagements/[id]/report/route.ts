import { NextResponse } from "next/server";
import { assessmentReport } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function GET(_request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    return NextResponse.json(assessmentReport(id));
  } catch (error) {
    return jsonError(error);
  }
}
