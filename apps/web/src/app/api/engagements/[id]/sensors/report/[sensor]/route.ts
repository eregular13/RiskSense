import path from "node:path";
import { NextResponse } from "next/server";
import { ingestReport } from "@senseready/engine";
import { getReportSensor } from "@senseready/sensors";
import { resolveRepoRoot } from "@senseready/store";
import { jsonError } from "@/lib/http";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string; sensor: string }> },
) {
  try {
    const { id, sensor } = await context.params;
    const descriptor = getReportSensor(sensor);
    if (!descriptor) throw new Error(`Unknown report sensor: ${sensor}`);
    const body = (await request.json().catch(() => ({}))) as { reportPath?: string; fixture?: boolean };
    const reportPath =
      body.reportPath ||
      (body.fixture !== false ? path.join(resolveRepoRoot(), descriptor.fixture) : "");
    if (!reportPath) throw new Error("reportPath is required.");
    const findings = ingestReport(id, sensor, reportPath);
    return NextResponse.json({ findings });
  } catch (error) {
    return jsonError(error);
  }
}
