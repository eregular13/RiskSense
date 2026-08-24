import { NextResponse } from "next/server";

/** Exchanges a valid API key for an httpOnly session cookie used by the browser UI. */
export async function POST(request: Request) {
  const key = process.env.SENSEREADY_API_KEY;
  if (!key) {
    // Auth disabled — nothing to log in to.
    return NextResponse.json({ ok: true, authDisabled: true });
  }
  let body: { key?: string };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }
  if (!body.key || body.key !== key) {
    return NextResponse.json({ error: "Invalid API key" }, { status: 401 });
  }
  const response = NextResponse.json({ ok: true });
  response.cookies.set("sr_session", key, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 60 * 60 * 8,
  });
  return response;
}

export async function DELETE() {
  const response = NextResponse.json({ ok: true });
  response.cookies.set("sr_session", "", { path: "/", maxAge: 0 });
  return response;
}
