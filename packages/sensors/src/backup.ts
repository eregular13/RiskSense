import type { Severity } from "@senseready/schema";
import { DATA_RECOVERY } from "./common-controls";
import { buildFinding, parseRecords, statusIn, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

export function parseBackup(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["backups", "jobs", "systems", "results", "items"],
    headerHints: ["system", "asset", "status", "last backup", "encrypted"],
  });

  let systems = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const system = get("system", "asset", "host", "name", "job", "server");
    if (!system) continue;
    recognized += 1;
    systems += 1;

    const status = get("status", "result", "backup status", "state");
    const encrypted = truthy(get("encrypted", "encryption"));
    const tested = truthy(get("tested", "restore tested", "recovery tested"));
    // "completed with errors" is not exactly "completed", so it counts as failing.
    const failing = status.trim() !== "" && !statusIn(status, ["success", "ok", "completed", "healthy", "passed"]);

    const issues: string[] = [];
    let severity: Severity = "low";
    if (failing) {
      issues.push(`backup status is "${status}"`);
      severity = "high";
    }
    if (encrypted === false) {
      issues.push("backups are not encrypted");
      severity = worst(severity, "medium");
    }
    if (tested === false) {
      issues.push("recovery has never been tested");
      severity = worst(severity, "medium");
    }
    if (!issues.length) continue;

    findings.push(
      buildFinding({
        ctx,
        source: "backup",
        severity,
        title: `Backup gap: ${system}`,
        description: `Data recovery gap for "${system}": ${issues.join("; ")}.`,
        asset: system,
        tags: ["backup", "data-recovery", failing ? "failing" : "", encrypted === false ? "unencrypted" : ""].filter(Boolean),
        mappedControls: [DATA_RECOVERY],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized backup report: expected a 'System'/'Asset' and 'Status' column.");
  }

  return { findings, summary: { systems, atRisk: findings.length } };
}

function truthy(value: string): boolean | null {
  if (value.trim() === "") return null;
  // Exact match so "not encrypted" / "unencrypted" are not read as true.
  return statusIn(value, ["true", "yes", "y", "enabled", "encrypted", "passed", "1"]);
}

const ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];
function worst(a: Severity, b: Severity): Severity {
  return ORDER.indexOf(a) >= ORDER.indexOf(b) ? a : b;
}

export const backupSensor: ReportSensor = {
  id: "backup",
  label: "Backup & data recovery",
  detail:
    "Ingest a backup/restore report (CSV or JSON, e.g. Veeam, Rubrik, AWS Backup). Failed, missing, unencrypted, or untested backups become data-recovery gaps.",
  fixture: "lab/fixtures/backup/backup-report.csv",
  parse: parseBackup,
  summaryMessage: (s) => `Backup & recovery: ${s.atRisk} systems at risk of ${s.systems}`,
  cisControls: ["11"],
};
