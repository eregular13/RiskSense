import { NextResponse } from "next/server";
import { engagementOverview, updateEngagement } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function GET(_request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    return NextResponse.json(engagementOverview(id));
  } catch (error) {
    return jsonError(error);
  }
}

export async function PATCH(request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    const body = await request.json();
    const engagement = updateEngagement(id, body);
    return NextResponse.json({ engagement });
  } catch (error) {
    return jsonError(error);
  }
}
