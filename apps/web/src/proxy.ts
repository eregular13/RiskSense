import { NextResponse, type NextRequest } from "next/server";

const PUBLIC_PATHS = ["/login", "/api/auth/login", "/api/health"];

/** Constant-time-ish string compare (edge runtime has no node crypto). */
function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function proxy(req: NextRequest) {
  const key = process.env.SENSEREADY_API_KEY;
  // Auth is enforced only when an API key is configured. This keeps local dev
  // frictionless while making the deployment lockable with a single env var.
  if (!key) return NextResponse.next();

  const { pathname } = req.nextUrl;
  // Never gate framework internals (RSC/HMR/dev overlay) or public paths.
  if (pathname.startsWith("/_next") || pathname.startsWith("/__next")) {
    return NextResponse.next();
  }
  if (PUBLIC_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`))) {
    return NextResponse.next();
  }

  const authHeader = req.headers.get("authorization");
  const bearer = authHeader?.toLowerCase().startsWith("bearer ") ? authHeader.slice(7) : null;
  const provided = bearer ?? req.headers.get("x-api-key") ?? req.cookies.get("sr_session")?.value ?? null;

  if (provided && safeEqual(provided, key)) return NextResponse.next();

  if (pathname.startsWith("/api/")) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const loginUrl = req.nextUrl.clone();
  loginUrl.pathname = "/login";
  loginUrl.search = `?next=${encodeURIComponent(pathname)}`;
  return NextResponse.redirect(loginUrl);
}

export const config = {
  // Run on everything except framework internals and static assets. API and page
  // gating happens inside proxy(); _next is additionally guarded there for HMR.
  matcher: ["/((?!_next|favicon.ico|.*\\.(?:png|jpe?g|svg|ico|webp|css|js|woff2?)$).*)"],
};
