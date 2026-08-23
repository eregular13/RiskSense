import { NextResponse } from "next/server";
import { generatePlan } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function POST(_request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    return NextResponse.json({ plan: generatePlan(id) });
  } catch (error) {
    return jsonError(error);
  }
}
