import path from "node:path";
import { NextResponse } from "next/server";
import { resolveRepoRoot } from "@senseready/store";
import { jsonError } from "@/lib/http";

type RouteContext = { params: Promise<{ id: string }> };

/**
 * Shared handler for the report-ingest sensors (SCuBA, Purple Knight, Forest
 * Druid). Reads `{ reportPath }` or falls back to the bundled lab fixture when
 * `fixture` is not explicitly false.
 */
export function reportIngestRoute(
  ingest: (engagementId: string, reportPath: string) => unknown,
  fixtureRelativePath: string,
) {
  return async function POST(request: Request, context: RouteContext) {
    try {
      const { id } = await context.params;
      const body = (await request.json().catch(() => ({}))) as {
        reportPath?: string;
        fixture?: boolean;
      };
      const reportPath =
        body.reportPath ||
        (body.fixture !== false ? path.join(resolveRepoRoot(), fixtureRelativePath) : "");
      if (!reportPath) throw new Error("reportPath is required.");
      const findings = ingest(id, reportPath);
      return NextResponse.json({ findings });
    } catch (error) {
      return jsonError(error);
    }
  };
}
