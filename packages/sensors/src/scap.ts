import type { MappedControl } from "@senseready/schema";
import {
  AUDIT_LOGGING,
  CRYPTO_IN_TRANSIT,
  IAM_LEAST_PRIVILEGE,
  NETWORK_SECURITY,
  SECURE_CONFIG,
} from "./common-controls";
import { buildFinding, normalizeToolSeverity, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter, parseCsvRecords, parseJsonRecords, stripBom } from "./util";

export function parseScap(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const trimmed = stripBom(raw.trim());
  const rows =
    trimmed.startsWith("{") || trimmed.startsWith("[")
      ? parseJsonRecords(raw, ["rule_results", "results", "rules", "findings"])
      : parseCsvRecords(raw, { headerHints: ["rule", "title", "result", "severity"] });

  let failed = 0;
  let passed = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const title = get("title", "rule title", "rule", "rule id", "description");
    if (!title) continue;
    recognized += 1;
    const result = get("result", "status", "outcome").toLowerCase();
    if (["pass", "passed", "fixed"].includes(result)) {
      passed += 1;
      continue;
    }
    if (!["fail", "failed", "error", "unknown"].includes(result) && result !== "") continue; // notchecked/notapplicable
    failed += 1;

    const host = get("host", "target", "hostname", "benchmark host") || "Benchmark host";
    const benchmark = get("benchmark", "profile", "cis benchmark");
    findings.push(
      buildFinding({
        ctx,
        source: "scap",
        severity: normalizeToolSeverity(get("severity", "risk")),
        title,
        description:
          [get("description", "rationale"), get("fix", "remediation", "fixtext")].filter(Boolean).join(" ") ||
          "A SCAP/CIS benchmark rule failed on this host.",
        asset: [host, benchmark].filter(Boolean).join(" · "),
        tags: ["scap", "benchmark", get("ident", "cce") && `cce:${get("ident", "cce")}`].filter(Boolean),
        mappedControls: [benchmarkControl(title)],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized SCAP/CIS-CAT export: expected a 'Rule'/'Title' column or field.");
  }

  return { findings, summary: { rules: failed + passed, failed, passed } };
}

function benchmarkControl(title: string): MappedControl {
  const text = title.toLowerCase();
  if (/(ssh|tls|ssl|cipher|crypto|fips)/.test(text)) return CRYPTO_IN_TRANSIT;
  if (/(auditd|audit|logging|accounting|syslog)/.test(text)) return AUDIT_LOGGING;
  if (/(password|account|sudo|privilege|permission|umask|\blogin\b)/.test(text)) return IAM_LEAST_PRIVILEGE;
  if (/(firewall|iptables|nftables|network|open port)/.test(text)) return NETWORK_SECURITY;
  return SECURE_CONFIG;
}

export const scapSensor: ReportSensor = {
  id: "scap",
  label: "SCAP / CIS-CAT benchmark",
  detail:
    "Ingest-only. Import an OpenSCAP or CIS-CAT benchmark results export (CSV or JSON derived from XCCDF). Failed benchmark rules become secure-configuration findings.",
  fixture: "lab/fixtures/scap/cis-cat-results.csv",
  parse: parseScap,
  summaryMessage: (s) => `SCAP/CIS benchmark: ${s.failed} failed, ${s.passed} passed across ${s.rules} rules`,
  cisControls: ["3", "4", "6", "8", "12"],
};
