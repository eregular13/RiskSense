export const PUBLIC_PATHS = ["/login", "/api/auth/login", "/api/health"];

export function isPublicPath(pathname: string): boolean {
  if (pathname.startsWith("/_next") || pathname.startsWith("/__next")) return true;
  return PUBLIC_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

/** SHA-256 hex digest using Web Crypto (available in both the edge and Node runtimes). */
export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Constant-time comparison of two equal-length hex strings. */
export function safeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export type AuthOutcome = "allow" | "deny" | "redirect";

/**
 * Decide whether a request is authorized. Auth is enforced only when a key is
 * configured. The session cookie stores the SHA-256 of the key (never the raw
 * secret); header clients send the raw key, which is hashed before comparison.
 * All comparisons are over fixed-length hex to avoid leaking length via timing.
 */
export async function authorizeRequest(opts: {
  key: string | undefined;
  pathname: string;
  isApi: boolean;
  header: string | null;
  cookie: string | null;
}): Promise<AuthOutcome> {
  if (!opts.key) return "allow";
  if (isPublicPath(opts.pathname)) return "allow";

  const expected = await sha256Hex(opts.key);
  const headerHash = opts.header ? await sha256Hex(opts.header) : null;
  const authorized =
    (headerHash !== null && safeEqualHex(headerHash, expected)) ||
    (opts.cookie !== null && safeEqualHex(opts.cookie, expected));

  if (authorized) return "allow";
  return opts.isApi ? "deny" : "redirect";
}

/** The value stored in the session cookie for a given key (its SHA-256). */
export async function sessionCookieValue(key: string): Promise<string> {
  return sha256Hex(key);
}
