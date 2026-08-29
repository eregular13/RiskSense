import { NextResponse } from "next/server";
import { REPORT_SENSORS } from "@senseready/sensors";

// Lists the registered report-ingest sensors so the Collect UI can render a
// card per sensor without hard-coding each one.
export async function GET() {
  return NextResponse.json({
    sensors: REPORT_SENSORS.map((sensor) => ({
      id: sensor.id,
      label: sensor.label,
      detail: sensor.detail,
    })),
  });
}
