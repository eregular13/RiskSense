import { NextResponse } from "next/server";
import { ingestPurpleKnightReport } from "@senseready/engine";
import { resolveRepoRoot } from "@senseready/store";
import path from "node:path";
import { jsonError } from "@/lib/http";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    const body = (await request.json().catch(() => ({}))) as { reportPath?: string; fixture?: boolean };
    const reportPath =
      body.reportPath ||
      (body.fixture !== false
        ? path.join(resolveRepoRoot(), "lab/fixtures/purple-knight/purple-knight-indicators.csv")
        : "");
    if (!reportPath) throw new Error("reportPath is required.");
    const findings = ingestPurpleKnightReport(id, reportPath);
    return NextResponse.json({ findings });
  } catch (error) {
    return jsonError(error);
  }
}
