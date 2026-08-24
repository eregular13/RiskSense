import { NextResponse } from "next/server";
import { cisCoverage } from "@senseready/sensors";

// CIS Controls v8.1 coverage: which of the 18 Controls have at least one sensor
// producing evidence, and which sensors cover each.
export async function GET() {
  return NextResponse.json(cisCoverage());
}
