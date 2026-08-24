import { SECRETS_MGMT } from "./common-controls";
import { buildFinding, type IngestResult, type ReportSensor } from "./ingest";
import { stripBom } from "./util";

/**
 * Gitleaks emits a JSON array of leaks: `[{ RuleID, Description, File,
 * StartLine, Commit, Author, Secret }]` (a `{ findings: [...] }` wrapper is also
 * accepted). The `Secret` value is redacted by the shared `redact()` helper.
 */
export function parseSecrets(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const parsed = JSON.parse(stripBom(raw.trim())) as unknown;
  const leaks = Array.isArray(parsed)
    ? parsed
    : Array.isArray((parsed as Record<string, unknown>)?.findings)
      ? ((parsed as Record<string, unknown>).findings as unknown[])
      : null;
  if (!leaks) {
    throw new Error("Not a recognized Gitleaks report: expected a JSON array of leaks.");
  }

  const findings = leaks
    .filter((leak): leak is Record<string, unknown> => Boolean(leak) && typeof leak === "object")
    .map((leak) => {
      const rule = String(leak.RuleID ?? leak.ruleID ?? leak.rule ?? "secret");
      const file = String(leak.File ?? leak.file ?? "repository");
      const line = String(leak.StartLine ?? leak.startLine ?? "");
      const commit = String(leak.Commit ?? leak.commit ?? "");
      return buildFinding({
        ctx,
        source: "secrets",
        // A committed live credential is treated as high severity by default.
        severity: "high",
        title: `Exposed secret: ${String(leak.Description ?? rule)}`,
        description:
          `A ${rule} secret was detected in ${file}${line ? `:${line}` : ""}` +
          (commit ? ` (commit ${commit.slice(0, 10)})` : "") +
          ". Treat the credential as compromised and rotate it.",
        asset: file,
        tags: ["secrets", "leak", rule.toLowerCase()].filter(Boolean),
        mappedControls: [SECRETS_MGMT],
        raw: leak,
      });
    });

  return { findings, summary: { secrets: findings.length } };
}

export const secretsSensor: ReportSensor = {
  id: "secrets",
  label: "Secret scanning (Gitleaks)",
  detail:
    "Ingest-only. Import a Gitleaks JSON report of leaked secrets. Detected credentials become secrets-management findings; the secret value itself is redacted.",
  fixture: "lab/fixtures/secrets/gitleaks-report.json",
  parse: parseSecrets,
  summaryMessage: (s) => `Secret scanning: ${s.secrets} exposed secrets`,
  cisControls: ["5", "16"],
};
