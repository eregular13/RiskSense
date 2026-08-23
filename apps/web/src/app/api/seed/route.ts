import { NextResponse } from "next/server";
import { seedLabEngagement } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function POST() {
  try {
    const engagement = seedLabEngagement();
    return NextResponse.json({ engagement });
  } catch (error) {
    return jsonError(error);
  }
}
