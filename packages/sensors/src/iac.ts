import { SECURE_DEVELOPMENT } from "./common-controls";
import { buildFinding, normalizeToolSeverity, type IngestResult, type ReportSensor } from "./ingest";
import { stripBom } from "./util";

/**
 * Accepts Checkov (`results.failed_checks[]`) and tfsec (`results[]`) JSON, or a
 * flat array of failed IaC checks. Each failed check is a pre-deployment
 * secure-configuration gap.
 */
export function parseIac(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const parsed = JSON.parse(stripBom(raw.trim())) as Record<string, unknown>;
  const checks = extractChecks(parsed);
  if (!checks) {
    throw new Error("Not a recognized IaC report: expected Checkov 'results.failed_checks' or tfsec 'results'.");
  }

  const findings = checks.map((item) => {
    const c = item as Record<string, unknown>;
    const id = String(c.check_id ?? c.rule_id ?? c.long_id ?? c.id ?? "IaC check");
    const name = String(c.check_name ?? c.rule_description ?? c.description ?? c.rule_id ?? "IaC misconfiguration");
    const resource = String(c.resource ?? c.resource_address ?? "");
    const file = filePath(c);
    return buildFinding({
      ctx,
      source: "iac",
      severity: normalizeToolSeverity(c.severity ?? "medium"),
      title: `${id}: ${name}`,
      description:
        `${name}.` + (resource ? ` Resource ${resource}.` : "") + (c.guideline ? ` ${String(c.guideline)}` : ""),
      asset: [file, resource].filter(Boolean).join(" · ") || "IaC template",
      tags: ["iac", "misconfig", id.toLowerCase()].filter(Boolean),
      mappedControls: [SECURE_DEVELOPMENT],
      raw: c,
    });
  });

  return { findings, summary: { failedChecks: findings.length } };
}

function extractChecks(parsed: Record<string, unknown>): unknown[] | null {
  const results = parsed.results;
  if (results && typeof results === "object" && Array.isArray((results as Record<string, unknown>).failed_checks)) {
    return (results as Record<string, unknown>).failed_checks as unknown[];
  }
  if (Array.isArray(results)) return results;
  if (Array.isArray(parsed.failed_checks)) return parsed.failed_checks as unknown[];
  if (Array.isArray(parsed)) return parsed as unknown[];
  return null;
}

function filePath(check: Record<string, unknown>): string {
  if (typeof check.file_path === "string") return check.file_path;
  const location = check.location as Record<string, unknown> | undefined;
  if (location && typeof location.filename === "string") return location.filename;
  return "";
}

export const iacSensor: ReportSensor = {
  id: "iac",
  label: "IaC scan (Checkov/tfsec)",
  detail:
    "Ingest-only. Import a Checkov or tfsec JSON report of failed infrastructure-as-code checks. Findings map to secure-development / IaC controls.",
  fixture: "lab/fixtures/iac/checkov-results.json",
  parse: parseIac,
  summaryMessage: (s) => `IaC scan: ${s.failedChecks} failed checks`,
  cisControls: ["4", "16"],
};
