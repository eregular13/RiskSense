import { describe, expect, it } from "vitest";
import { authorizeRequest, isPublicPath, safeEqualHex, sha256Hex, sessionCookieValue } from "./auth";

describe("auth helpers", () => {
  it("hashes deterministically and compares constant-length hex", async () => {
    const h = await sha256Hex("secret");
    expect(h).toHaveLength(64);
    expect(await sha256Hex("secret")).toBe(h);
    expect(safeEqualHex(h, h)).toBe(true);
    expect(safeEqualHex(h, await sha256Hex("other"))).toBe(false);
    expect(safeEqualHex("ab", "abc")).toBe(false);
  });

  it("treats framework/public paths as public", () => {
    expect(isPublicPath("/login")).toBe(true);
    expect(isPublicPath("/api/health")).toBe(true);
    expect(isPublicPath("/api/auth/login")).toBe(true);
    expect(isPublicPath("/_next/static/x.js")).toBe(true);
    expect(isPublicPath("/api/engagements")).toBe(false);
    expect(isPublicPath("/engagements/e1")).toBe(false);
  });
});

describe("authorizeRequest", () => {
  const key = "test-key";

  it("allows everything when no key is configured", async () => {
    expect(await authorizeRequest({ key: undefined, pathname: "/api/x", isApi: true, header: null, cookie: null })).toBe(
      "allow",
    );
  });

  it("allows public paths even without credentials", async () => {
    expect(await authorizeRequest({ key, pathname: "/api/health", isApi: true, header: null, cookie: null })).toBe(
      "allow",
    );
    expect(await authorizeRequest({ key, pathname: "/login", isApi: false, header: null, cookie: null })).toBe("allow");
  });

  it("denies API requests without valid credentials (401)", async () => {
    expect(await authorizeRequest({ key, pathname: "/api/engagements", isApi: true, header: null, cookie: null })).toBe(
      "deny",
    );
    expect(
      await authorizeRequest({ key, pathname: "/api/engagements", isApi: true, header: "wrong", cookie: null }),
    ).toBe("deny");
  });

  it("redirects page requests without valid credentials", async () => {
    expect(await authorizeRequest({ key, pathname: "/engagements/e1", isApi: false, header: null, cookie: null })).toBe(
      "redirect",
    );
  });

  it("allows with a valid raw-key header (bearer/x-api-key)", async () => {
    expect(await authorizeRequest({ key, pathname: "/api/engagements", isApi: true, header: key, cookie: null })).toBe(
      "allow",
    );
  });

  it("allows with a valid hashed session cookie (raw key not stored)", async () => {
    const cookie = await sessionCookieValue(key);
    expect(cookie).not.toBe(key);
    expect(await authorizeRequest({ key, pathname: "/engagements/e1", isApi: false, header: null, cookie })).toBe(
      "allow",
    );
    // The raw key is NOT a valid cookie value (cookie holds the hash).
    expect(await authorizeRequest({ key, pathname: "/engagements/e1", isApi: false, header: null, cookie: key })).toBe(
      "redirect",
    );
  });
});
