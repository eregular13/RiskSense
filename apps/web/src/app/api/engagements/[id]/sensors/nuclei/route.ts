import { NextResponse } from "next/server";
import { collectNuclei, loadNucleiFixture } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    const body = (await request.json().catch(() => ({}))) as {
      fixture?: boolean;
      targets?: string[];
      tags?: string[];
    };
    if (body.fixture) {
      const findings = loadNucleiFixture(id);
      return NextResponse.json({ findings, mode: "fixture" });
    }
    const result = await collectNuclei({
      engagementId: id,
      targets: body.targets ?? ["http://localhost:30080"],
      tags: body.tags,
    });
    return NextResponse.json(result);
  } catch (error) {
    return jsonError(error);
  }
}
