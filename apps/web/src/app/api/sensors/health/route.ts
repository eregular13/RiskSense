import { NextResponse } from "next/server";
import { sensorHealth } from "@senseready/engine";

export async function GET() {
  return NextResponse.json({ sensors: sensorHealth() });
}
