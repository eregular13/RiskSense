import { NextResponse } from "next/server";
import { createEngagement, listEngagements } from "@senseready/engine";
import { CreateEngagementSchema } from "@senseready/schema";
import { jsonError } from "@/lib/http";

export async function GET() {
  try {
    return NextResponse.json({ engagements: listEngagements() });
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(request: Request) {
  try {
    const body = CreateEngagementSchema.parse(await request.json());
    const engagement = createEngagement(body);
    return NextResponse.json({ engagement }, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}
