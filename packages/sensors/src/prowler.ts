import type { MappedControl } from "@senseready/schema";
import {
  AUDIT_LOGGING,
  CRYPTO_AT_REST,
  CRYPTO_IN_TRANSIT,
  DATA_PROTECTION,
  IAM_LEAST_PRIVILEGE,
  NETWORK_SECURITY,
  SECURE_CONFIG,
} from "./common-controls";
import { buildFinding, normalizeToolSeverity, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter, parseCsvRecords, parseJsonRecords, stripBom } from "./util";

export function parseProwler(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const trimmed = stripBom(raw.trim());
  const rows =
    trimmed.startsWith("{") || trimmed.startsWith("[")
      ? parseJsonRecords(raw, ["findings", "results", "data"])
      : parseCsvRecords(raw, { headerHints: ["check_id", "check_title", "service_name", "status", "severity"] });

  let failed = 0;
  let passed = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const title = get("check_title", "check_id", "title", "finding_info.title", "checktitle");
    if (!title) continue;
    recognized += 1;
    const status = get("status", "status_code", "result", "finding_info.status_code").toLowerCase();
    if (status.includes("pass") || status === "ok") {
      passed += 1;
      continue;
    }
    if (status && !status.includes("fail") && !status.includes("alarm")) continue; // skip MANUAL/INFO
    failed += 1;

    const provider = get("provider", "cloud", "cloud_provider", "cloud.provider") || "cloud";
    const service = get("service_name", "service", "servicename", "resources.group.name");
    const region = get("region", "location", "cloud.region");
    const resource = get(
      "resource_uid",
      "resource_id",
      "resource_arn",
      "resource",
      "resourceid",
      "resources.uid",
      "resources.0.uid",
    );
    const remediation = get("remediation_recommendation_text", "remediation", "remediation.recommendation.text");
    const risk = get("risk", "status_extended", "description", "statusextended");

    findings.push(
      buildFinding({
        ctx,
        source: "prowler",
        severity: normalizeToolSeverity(get("severity")),
        title,
        description: [risk, remediation].filter(Boolean).join(" ") || "Prowler flagged a cloud misconfiguration.",
        asset: [provider.toUpperCase(), region, resource].filter(Boolean).join(" · ") || "Cloud account",
        tags: ["prowler", "cloud", provider.toLowerCase(), service.toLowerCase()].filter(Boolean),
        mappedControls: [cloudControl(service, title)],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized Prowler export: expected a 'check_title'/'check_id' column or field.");
  }

  return { findings, summary: { checks: failed + passed, failed, passed } };
}

function cloudControl(service: string, title: string): MappedControl {
  const text = `${service} ${title}`.toLowerCase();
  if (/(iam|identity|role|policy|mfa|password|privilege|access key|user)/.test(text)) return IAM_LEAST_PRIVILEGE;
  if (/(log|cloudtrail|config|audit|monitor|flow log|trail)/.test(text)) return AUDIT_LOGGING;
  if (/(encrypt|kms|cmk|at rest|unencrypted volume|bucket encryption)/.test(text)) return CRYPTO_AT_REST;
  if (/(tls|ssl|https|in transit|insecure protocol)/.test(text)) return CRYPTO_IN_TRANSIT;
  if (/(public|exposed|0\.0\.0\.0|security group|firewall|network|ingress|port)/.test(text)) return NETWORK_SECURITY;
  if (/(s3|bucket|blob|storage|public access|sharing|snapshot public)/.test(text)) return DATA_PROTECTION;
  return SECURE_CONFIG;
}

export const prowlerSensor: ReportSensor = {
  id: "prowler",
  label: "Prowler (Cloud posture)",
  detail:
    "Ingest-only. Import a Prowler multi-cloud (AWS/Azure/GCP) findings export (CSV or JSON/OCSF). Failed cloud posture checks become control gaps. SenseReady does not scan a live cloud account.",
  fixture: "lab/fixtures/prowler/prowler-findings.csv",
  parse: parseProwler,
  summaryMessage: (s) => `Prowler: ${s.failed} failed, ${s.passed} passed across ${s.checks} cloud checks`,
  cisControls: ["3", "4", "6", "8", "12"],
};
