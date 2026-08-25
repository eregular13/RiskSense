import { NextResponse, type NextRequest } from "next/server";
import { authorizeRequest } from "./lib/auth";

export async function proxy(req: NextRequest) {
  const key = process.env.SENSEREADY_API_KEY;
  // Auth is enforced only when an API key is configured. This keeps local dev
  // frictionless while making the deployment lockable with a single env var.
  if (!key) return NextResponse.next();

  const { pathname } = req.nextUrl;
  const authHeader = req.headers.get("authorization");
  const bearer = authHeader?.toLowerCase().startsWith("bearer ") ? authHeader.slice(7) : null;
  const header = bearer ?? req.headers.get("x-api-key");
  const cookie = req.cookies.get("sr_session")?.value ?? null;

  const outcome = await authorizeRequest({
    key,
    pathname,
    isApi: pathname.startsWith("/api/"),
    header,
    cookie,
  });

  if (outcome === "allow") return NextResponse.next();
  if (outcome === "deny") return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const loginUrl = req.nextUrl.clone();
  loginUrl.pathname = "/login";
  loginUrl.search = `?next=${encodeURIComponent(pathname)}`;
  return NextResponse.redirect(loginUrl);
}

export const config = {
  // Run on everything except framework internals and static assets. API and page
  // gating happens inside proxy(); _next is additionally guarded in authorizeRequest.
  matcher: ["/((?!_next|favicon.ico|.*\\.(?:png|jpe?g|svg|ico|webp|css|js|woff2?)$).*)"],
};
