import { NextResponse } from "next/server";
import { safeEqualHex, sessionCookieValue, sha256Hex } from "@/lib/auth";

// Best-effort in-memory rate limit for the shared-secret login. Per-process
// (sufficient for the single-node deployment model); resets on a fixed window.
const WINDOW_MS = 60_000;
const MAX_ATTEMPTS = 10;
const attempts = new Map<string, { count: number; resetAt: number }>();

function rateLimited(ip: string): boolean {
  const now = Date.now();
  const rec = attempts.get(ip);
  if (!rec || now > rec.resetAt) {
    attempts.set(ip, { count: 1, resetAt: now + WINDOW_MS });
    return false;
  }
  rec.count += 1;
  return rec.count > MAX_ATTEMPTS;
}

/** Exchanges a valid API key for an httpOnly session cookie (stores the key's hash, not the key). */
export async function POST(request: Request) {
  const key = process.env.SENSEREADY_API_KEY;
  if (!key) {
    // Auth disabled — nothing to log in to.
    return NextResponse.json({ ok: true, authDisabled: true });
  }

  const ip = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  if (rateLimited(ip)) {
    return NextResponse.json({ error: "Too many attempts. Try again shortly." }, { status: 429 });
  }

  let body: { key?: string };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }
  if (typeof body.key !== "string" || !body.key) {
    return NextResponse.json({ error: "Missing key" }, { status: 400 });
  }
  const provided = await sha256Hex(body.key);
  const expected = await sha256Hex(key);
  if (!safeEqualHex(provided, expected)) {
    return NextResponse.json({ error: "Invalid API key" }, { status: 401 });
  }

  const response = NextResponse.json({ ok: true });
  response.cookies.set("sr_session", await sessionCookieValue(key), {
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
