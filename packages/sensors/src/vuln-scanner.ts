import { VULN_MGMT } from "./common-controls";
import { buildFinding, normalizeToolSeverity, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter, parseCsvRecords, parseJsonRecords, stripBom } from "./util";

export function parseVulnScanner(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const trimmed = stripBom(raw.trim());
  const rows =
    trimmed.startsWith("{") || trimmed.startsWith("[")
      ? parseJsonRecords(raw, ["vulnerabilities", "findings", "results", "items"])
      : parseCsvRecords(raw, { headerHints: ["name", "plugin name", "risk", "severity", "cve", "host"] });

  let vulnerable = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const name = get("name", "plugin name", "pluginname", "vulnerability", "title", "nvt name");
    if (!name) continue;
    recognized += 1;
    const severity = normalizeToolSeverity(get("risk", "severity", "threat", "cvss3_base_score", "cvss", "cvss_base_score"));
    if (severity === "info") continue; // Nessus "None"/informational plugins are not vulnerabilities
    vulnerable += 1;

    const host = get("host", "ip", "ip address", "asset", "target", "hostname") || "host";
    const port = get("port", "protocol");
    const cve = get("cve", "cves");
    findings.push(
      buildFinding({
        ctx,
        source: "vuln_scanner",
        severity,
        title: name,
        description:
          [get("synopsis", "summary", "description"), get("solution", "remediation", "fix")]
            .filter(Boolean)
            .join(" ") || "A credentialed vulnerability scan reported this weakness.",
        asset: [host, port].filter(Boolean).join(":"),
        cve: cve ? cve.split(/[,\s]+/).filter(Boolean).map((value) => value.toUpperCase()) : [],
        tags: ["vuln-scan", get("plugin id", "plugin") && `plugin:${get("plugin id", "plugin")}`].filter(Boolean),
        mappedControls: [VULN_MGMT],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized vulnerability-scanner export: expected a 'Name'/'Plugin Name' column or field.");
  }

  return { findings, summary: { vulnerabilities: vulnerable } };
}

export const vulnScannerSensor: ReportSensor = {
  id: "vuln_scanner",
  label: "Vulnerability scanner",
  detail:
    "Ingest-only. Import a credentialed vulnerability scan export (Nessus/Tenable, Qualys, OpenVAS — CSV or JSON). Reported vulnerabilities become vulnerability-management findings. No live scan is run.",
  fixture: "lab/fixtures/vuln-scanner/nessus-scan.csv",
  parse: parseVulnScanner,
  summaryMessage: (s) => `Vulnerability scan: ${s.vulnerabilities} vulnerabilities ingested`,
  cisControls: ["7"],
};
