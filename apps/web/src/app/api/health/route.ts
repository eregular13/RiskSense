import { NextResponse } from "next/server";
import { sensorHealth } from "@senseready/engine";

export async function GET() {
  return NextResponse.json({
    name: "SenseReady",
    ok: true,
    sensors: sensorHealth(),
  });
}
