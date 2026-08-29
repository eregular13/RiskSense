import { ENDPOINT_PROTECTION } from "./common-controls";
import {
  buildFinding,
  normalizeToolSeverity,
  parseRecords,
  statusIn,
  type IngestResult,
  type ReportSensor,
} from "./ingest";
import { fieldGetter } from "./util";

export function parseEdr(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["detections", "alerts", "endpoints", "results", "items"],
    headerHints: ["host", "endpoint", "detection", "threat", "severity", "status"],
  });

  let endpoints = 0;
  let detections = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const host = get("host", "endpoint", "device", "asset", "hostname");
    if (!host) continue;
    recognized += 1;
    endpoints += 1;

    const threat = get("detection", "threat", "malware", "name", "finding", "signature");
    const coverage = get("coverage", "protected", "agent", "agent status", "onboarded");
    // Exact tokens only, so benign values like "normal" / "known good" are not read as uncovered.
    const uncovered = statusIn(coverage, ["no", "false", "unprotected", "offline", "not installed", "missing", "none", "0"]);

    if (threat) {
      detections += 1;
      findings.push(
        buildFinding({
          ctx,
          source: "edr",
          severity: normalizeToolSeverity(get("severity", "risk") || "high"),
          title: `Endpoint detection: ${threat} on ${host}`,
          description:
            `EDR reported "${threat}" on ${host}` +
            (get("status", "state") ? ` (status: ${get("status", "state")}).` : ".") +
            " Contain the endpoint and confirm remediation.",
          asset: host,
          tags: ["edr", "endpoint", "malware"],
          mappedControls: [ENDPOINT_PROTECTION],
          raw: row,
        }),
      );
    } else if (uncovered) {
      findings.push(
        buildFinding({
          ctx,
          source: "edr",
          severity: "medium",
          title: `No EDR coverage: ${host}`,
          description: `Endpoint ${host} has no active EDR agent (coverage: ${coverage}). Deploy managed EDR to the asset.`,
          asset: host,
          tags: ["edr", "endpoint", "coverage-gap"],
          mappedControls: [ENDPOINT_PROTECTION],
          raw: row,
        }),
      );
    }
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized EDR export: expected a 'Host'/'Endpoint' column.");
  }

  return { findings, summary: { endpoints, detections } };
}

export const edrSensor: ReportSensor = {
  id: "edr",
  label: "EDR / endpoint",
  detail:
    "Ingest an EDR/endpoint export (CSV or JSON, e.g. Defender, CrowdStrike, SentinelOne). Active detections and endpoints lacking coverage become endpoint-protection gaps.",
  fixture: "lab/fixtures/edr/edr-detections.csv",
  parse: parseEdr,
  summaryMessage: (s) => `EDR: ${s.detections} detections across ${s.endpoints} endpoints`,
  cisControls: ["10"],
};
