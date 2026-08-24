import type { MappedControl, Severity } from "@senseready/schema";
import { buildFinding, parseRecords, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

/**
 * Control-attestation / self-assessment ingest. Each row is a CIS Controls v8.1
 * (or other framework) safeguard with a status (met / partial / not-met / n-a).
 * Non-compliant safeguards become findings mapped to the control the row itself
 * carries — so this single sensor evidences the process/governance safeguards
 * across every control (including 14 Awareness, 15 Service Providers, 17
 * Incident Response, and 18 Penetration Testing) that no scanner can observe.
 */
export function parseAttestation(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["safeguards", "controls", "responses", "results", "items"],
    headerHints: ["safeguard", "control", "control id", "title", "status", "cis"],
  });

  let met = 0;
  let gaps = 0;
  let notAssessed = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const safeguard = get("safeguard", "control id", "control", "safeguard id", "id");
    const title = get("title", "name", "description", "requirement");
    if (!safeguard && !title) continue;
    recognized += 1;

    const status = normalizeStatus(get("status", "result", "response", "implementation"));
    if (status === "met" || status === "na") {
      met += 1;
      continue;
    }
    // A blank/unrecognized status is "not yet assessed", not a hard failure.
    if (status === "unknown") {
      notAssessed += 1;
      continue;
    }
    gaps += 1;

    findings.push(
      buildFinding({
        ctx,
        source: "attestation",
        severity: severityFor(status, get("severity", "risk")),
        title: `${safeguard || "Control"}: ${title || "Control not fully implemented"}`.trim(),
        description:
          (get("notes", "detail", "evidence", "justification") ||
            `Self-assessed as ${status.replace("_", "-")}.`) +
          (get("owner", "responsible") ? ` Owner: ${get("owner", "responsible")}.` : ""),
        asset: get("scope", "system", "owner") || "Organization",
        tags: ["attestation", "self-assessment", status, safeguard.toLowerCase()].filter(Boolean),
        mappedControls: [attestationControl(row, safeguard, title)],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized control-attestation export: expected a 'Safeguard'/'Control' and 'Status' column.");
  }

  return { findings, summary: { safeguards: met + gaps + notAssessed, met, gaps, notAssessed } };
}

function attestationControl(
  row: Record<string, string>,
  safeguard: string,
  title: string,
): MappedControl {
  const get = fieldGetter(row);
  const cis = get("cis", "cis control", "cis safeguard") || (safeguard ? cisRef(safeguard) : "");
  return {
    cis,
    nist: get("nist", "nist csf", "csf"),
    iso: get("iso", "iso 27001", "iso27001"),
    title: title || cis || "Control attestation",
    rationale: get("notes", "justification") || "Control self-assessed as not fully implemented.",
    treatment:
      get("remediation", "plan", "recommendation") ||
      "Implement the control per CIS Controls v8.1 guidance, assign an owner, and re-attest with evidence.",
  };
}

function cisRef(safeguard: string): string {
  const trimmed = safeguard.trim();
  return /^cis\b/i.test(trimmed) ? trimmed : `CIS ${trimmed}`;
}

function normalizeStatus(value: string): "met" | "partial" | "not_met" | "na" | "unknown" {
  const status = value.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (["met", "implemented", "yes", "compliant", "pass", "passed", "in_place"].includes(status)) return "met";
  if (["partial", "partially_implemented", "partially", "in_progress"].includes(status)) return "partial";
  if (["na", "n_a", "not_applicable", "exempt"].includes(status)) return "na";
  if (
    ["not_met", "no", "non_compliant", "noncompliant", "fail", "failed", "not_implemented", "gap", "open"].includes(
      status,
    )
  ) {
    return "not_met";
  }
  return "unknown"; // blank or unrecognized -> not yet assessed (excluded, not a gap)
}

function severityFor(status: "met" | "partial" | "not_met" | "na" | "unknown", explicit: string): Severity {
  const raw = explicit.trim().toLowerCase();
  if (["critical", "high", "medium", "low", "info"].includes(raw)) return raw as Severity;
  return status === "partial" ? "medium" : "high";
}

export const attestationSensor: ReportSensor = {
  id: "attestation",
  label: "Control attestation (questionnaire)",
  detail:
    "Ingest a control self-assessment / questionnaire (CSV or JSON) of CIS v8.1 safeguards. Not-met and partial safeguards become control gaps — covering the process and governance controls (awareness, service providers, incident response, pen-test program) that scanners cannot observe.",
  fixture: "lab/fixtures/attestation/cis-self-assessment.csv",
  parse: parseAttestation,
  summaryMessage: (s) => `Control attestation: ${s.gaps} gaps, ${s.met} met across ${s.safeguards} safeguards`,
  cisControls: [
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18",
  ],
};
