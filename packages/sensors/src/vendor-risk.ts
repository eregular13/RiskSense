import type { Severity } from "@senseready/schema";
import { SERVICE_PROVIDER_MGMT } from "./common-controls";
import { buildFinding, parseRecords, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

/** Third-party / service-provider risk ratings (SecurityScorecard, BitSight, questionnaire results). */
export function parseVendorRisk(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["vendors", "providers", "results", "items"],
    headerHints: ["vendor", "provider", "grade", "score", "rating"],
  });

  let vendors = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const vendor = get("vendor", "provider", "name", "company", "third party");
    if (!vendor) continue;
    recognized += 1;
    vendors += 1;

    const grade = get("grade", "rating", "letter").trim().toUpperCase().charAt(0);
    const score = Number(get("score", "rating score", "security score").replace(/[^0-9.]/g, ""));
    const severity = ratingSeverity(grade, Number.isFinite(score) ? score : null);
    if (!severity) continue; // A/B or high score -> acceptable

    findings.push(
      buildFinding({
        ctx,
        source: "vendor_risk",
        severity,
        title: `Elevated third-party risk: ${vendor}`,
        description:
          `Service provider "${vendor}" has a security rating of ${grade || score || "below threshold"}` +
          (get("criticality", "tier") ? ` (criticality: ${get("criticality", "tier")})` : "") +
          `. ${get("issues", "findings", "notes") || "Review assurances and remediation."}`,
        asset: vendor,
        tags: ["vendor-risk", "third-party", get("criticality", "tier").toLowerCase()].filter(Boolean),
        mappedControls: [SERVICE_PROVIDER_MGMT],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized vendor-risk export: expected a 'Vendor'/'Provider' column.");
  }

  return { findings, summary: { vendors, atRisk: findings.length } };
}

function ratingSeverity(grade: string, score: number | null): Severity | null {
  if (grade === "F") return "critical";
  if (grade === "D") return "high";
  if (grade === "C") return "medium";
  if (grade === "A" || grade === "B") return null;
  if (score !== null) {
    if (score < 60) return "critical";
    if (score < 70) return "high";
    if (score < 80) return "medium";
    return null;
  }
  return null;
}

export const vendorRiskSensor: ReportSensor = {
  id: "vendor_risk",
  label: "Service provider risk",
  detail:
    "Ingest third-party / service-provider risk ratings (CSV or JSON, e.g. SecurityScorecard, BitSight, vendor questionnaires). Vendors below threshold become service-provider-management gaps.",
  fixture: "lab/fixtures/vendor-risk/vendor-ratings.csv",
  parse: parseVendorRisk,
  summaryMessage: (s) => `Service provider risk: ${s.atRisk} vendors at risk of ${s.vendors}`,
  cisControls: ["15"],
};
