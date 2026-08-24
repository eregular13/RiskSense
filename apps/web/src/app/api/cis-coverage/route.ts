import { NextResponse } from "next/server";
import { cisCoverage } from "@senseready/sensors";
import { cisCoverageForEngagement } from "@senseready/engine";
import { jsonError } from "@/lib/http";

// CIS Controls v8.1 coverage. Without `engagementId` this returns sensor
// capability (which controls a configured sensor *could* evidence). With
// `engagementId` it returns coverage computed from the findings actually
// ingested for that engagement.
export async function GET(request: Request) {
  try {
    const engagementId = new URL(request.url).searchParams.get("engagementId");
    return NextResponse.json(engagementId ? cisCoverageForEngagement(engagementId) : cisCoverage());
  } catch (error) {
    return jsonError(error);
  }
}
