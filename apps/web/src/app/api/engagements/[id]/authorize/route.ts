import { NextResponse } from "next/server";
import { authorize, setScope } from "@senseready/engine";
import { jsonError } from "@/lib/http";

export async function POST(request: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const { id } = await context.params;
    const body = await request.json();
    if (body.scope) {
      return NextResponse.json({ engagement: setScope(id, body.scope) });
    }
    const engagement = authorize(id, {
      authorizedBy: String(body.authorizedBy ?? ""),
      roeNotes: String(body.roeNotes ?? ""),
      acknowledged: Boolean(body.acknowledged),
    });
    return NextResponse.json({ engagement });
  } catch (error) {
    return jsonError(error);
  }
}
