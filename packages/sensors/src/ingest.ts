import type { Finding, Scope, Severity } from "@senseready/schema";
import { isHostInScope } from "./scope";
import { newId, nowIso, parseCsvRecords, parseJsonRecords, redact, stripBom } from "./util";

export type IngestContext = { engagementId: string; artifactPath: string; scope?: Scope };
export type IngestSummary = Record<string, number | string>;
export type IngestResult = { findings: Finding[]; summary: IngestSummary };

/**
 * A report-ingest sensor: a self-contained descriptor that turns an exported
 * report (CSV/JSON/etc.) into normalized findings with pre-mapped controls.
 * Adding a new system type to the platform is one descriptor + registry entry;
 * scope enforcement, file reading, persistence, and run recording are handled
 * centrally by the engine.
 */
export type ReportSensor = {
  id: string;
  label: string;
  detail: string;
  /** Repo-relative path to the bundled lab fixture used when no report is supplied. */
  fixture: string;
  parse: (raw: string, ctx: IngestContext) => IngestResult;
  summaryMessage: (summary: IngestSummary) => string;
  /** CIS Controls v8.1 control numbers this sensor can produce evidence for (for the coverage report). */
  cisControls?: string[];
};

/**
 * Whether a host/IP falls within the engagement's authorized scope. When the
 * engagement has no host/CIDR scope, nothing is filtered. Used by the external
 * (OSINT) sensors to drop rows for domains/IPs the engagement is not authorized
 * to assess.
 */
export function hostInScope(host: string, ctx: IngestContext): boolean {
  const scope = ctx.scope;
  if (!scope || (scope.hosts.length === 0 && scope.cidrs.length === 0)) return true;
  return isHostInScope(host, scope);
}

/** Auto-detect CSV vs JSON and return records keyed by lowercased header/field. */
export function parseRecords(
  raw: string,
  options: { jsonKeys: string[]; headerHints: string[] },
): Record<string, string>[] {
  const trimmed = stripBom(raw.trim());
  return trimmed.startsWith("{") || trimmed.startsWith("[")
    ? parseJsonRecords(raw, options.jsonKeys)
    : parseCsvRecords(raw, { headerHints: options.headerHints });
}

export function buildFinding(input: {
  ctx: IngestContext;
  source: string;
  severity: Severity;
  title: string;
  description: string;
  asset: string;
  tags?: string[];
  cwe?: string[];
  cve?: string[];
  mappedControls: Finding["mappedControls"];
  raw?: unknown;
}): Finding {
  return {
    id: newId("fnd"),
    engagementId: input.ctx.engagementId,
    source: input.source,
    severity: input.severity,
    title: input.title,
    description: input.description.trim(),
    asset: input.asset,
    cwe: input.cwe ?? [],
    cve: input.cve ?? [],
    tags: (input.tags ?? []).filter(Boolean),
    evidenceRef: input.ctx.artifactPath,
    observedAt: nowIso(),
    raw: redact(input.raw ?? {}),
    mappedControls: input.mappedControls,
    createdAt: nowIso(),
  };
}

/** Normalize a wide range of tool severity strings/scores to our scale. */
export function normalizeToolSeverity(value: unknown): Severity {
  const raw = String(value ?? "").trim().toLowerCase();
  if (["critical", "crit"].includes(raw)) return "critical";
  if (["high", "important", "error"].includes(raw)) return "high";
  if (["medium", "moderate", "warning", "warn", "med"].includes(raw)) return "medium";
  if (["low", "minor", "note", "notice"].includes(raw)) return "low";
  if (["info", "informational", "unknown", "none", "negligible"].includes(raw)) return "info";
  const numeric = Number(raw);
  if (Number.isFinite(numeric)) {
    // CVSS-style 0-10 banding.
    if (numeric >= 9) return "critical";
    if (numeric >= 7) return "high";
    if (numeric >= 4) return "medium";
    if (numeric > 0) return "low";
    return "info";
  }
  return "info";
}

/** Normalize a status token for exact comparison (lowercase, collapse separators). */
export function normalizeToken(value: string): string {
  return value.trim().toLowerCase().replace(/[\s_-]+/g, " ");
}

/**
 * Exact whole-string status match against a set of tokens. Avoids the substring
 * bug class where a negated status ("incomplete", "non-compliant", "not
 * encrypted", "unresolved") matches its positive token via `regex.test`.
 */
export function statusIn(value: string, tokens: string[]): boolean {
  const normalized = normalizeToken(value);
  return tokens.some((token) => normalizeToken(token) === normalized);
}
