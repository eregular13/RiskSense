import fs from "node:fs";
import path from "node:path";
import {
  AuthorizationError,
  type Engagement,
  type Scope,
  ScopeError,
} from "@senseready/schema";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export function parseTargetHost(target: string): string {
  const trimmed = target.trim();
  if (!trimmed) {
    throw new ScopeError("Target is empty.");
  }

  try {
    const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)
      ? trimmed
      : `http://${trimmed}`;
    const url = new URL(withScheme);
    return url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  } catch {
    const host = trimmed.split("/")[0]?.split(":")[0] ?? trimmed;
    return host.replace(/^\[|\]$/g, "").toLowerCase();
  }
}

export function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((part) => Number(part));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((nums[0]! << 24) >>> 0) + (nums[1]! << 16) + (nums[2]! << 8) + nums[3]!;
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.trim().split("/");
  if (!base || bitsRaw === undefined) return false;
  const bits = Number(bitsRaw);
  const ipN = ipv4ToInt(ip);
  const baseN = ipv4ToInt(base);
  if (ipN === null || baseN === null || !Number.isInteger(bits) || bits < 0 || bits > 32) {
    return false;
  }
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipN & mask) === (baseN & mask);
}

export function hostMatches(host: string, pattern: string): boolean {
  const h = host.toLowerCase();
  const p = pattern.trim().toLowerCase();
  if (!p) return false;
  if (p === h) return true;
  if (LOOPBACK_HOSTS.has(h) && LOOPBACK_HOSTS.has(p)) return true;
  if (p.startsWith("*.")) {
    const suffix = p.slice(1);
    return h.endsWith(suffix) && h !== suffix.slice(1);
  }
  return false;
}

export function isHostInScope(host: string, scope: Scope): boolean {
  const normalized = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (scope.hosts.some((pattern) => hostMatches(normalized, pattern))) {
    return true;
  }
  if (ipv4ToInt(normalized) !== null) {
    return scope.cidrs.some((cidr) => ipInCidr(normalized, cidr));
  }
  return false;
}

export function assertTargetInScope(target: string, scope: Scope): string {
  const host = parseTargetHost(target);
  if (!isHostInScope(host, scope)) {
    throw new ScopeError(
      `Target "${target}" (host ${host}) is outside the engagement allowlist.`,
    );
  }
  return host;
}

// Resolve symlinks when the path exists so a symlink inside an allowlisted
// directory cannot point outside the engagement scope. Falls back to a lexical
// resolve for paths that do not exist yet.
function canonicalize(inputPath: string): string {
  const resolved = path.resolve(inputPath);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

export function assertRepoInScope(inputPath: string, scope: Scope): string {
  if (!scope.repoPaths.length) {
    throw new ScopeError("No repository paths are allowlisted for this engagement.");
  }
  const resolved = canonicalize(inputPath);
  const allowed = scope.repoPaths.some((entry) => {
    const base = canonicalize(entry);
    return resolved === base || resolved.startsWith(base + path.sep);
  });
  if (!allowed) {
    throw new ScopeError(
      `Path "${resolved}" is outside the allowlisted repository paths.`,
    );
  }
  return resolved;
}

export function assertEngagementRunnable(engagement: Engagement): void {
  const auth = engagement.authorization;
  if (!auth.acknowledged) {
    throw new AuthorizationError(
      "Record rules of engagement and mark authorization before collecting telemetry.",
    );
  }
  if (!auth.authorizedBy.trim()) {
    throw new AuthorizationError("Authorization is missing the approving person.");
  }
  if (!auth.roeNotes.trim()) {
    throw new AuthorizationError("Rules of engagement notes are required.");
  }
  const { hosts, cidrs, repoPaths } = engagement.scope;
  if (!hosts.length && !cidrs.length && !repoPaths.length) {
    throw new ScopeError(
      "Scope is empty. Allowlist hosts, CIDRs, or repository paths first.",
    );
  }
}

export function assertNetworkScope(engagement: Engagement): void {
  assertEngagementRunnable(engagement);
  if (!engagement.scope.hosts.length && !engagement.scope.cidrs.length) {
    throw new ScopeError(
      "Network sensors require at least one allowlisted host or CIDR.",
    );
  }
}

export function assertRepoScope(engagement: Engagement): void {
  assertEngagementRunnable(engagement);
  if (!engagement.scope.repoPaths.length) {
    throw new ScopeError(
      "Code sensors require at least one allowlisted repository or report path.",
    );
  }
}
