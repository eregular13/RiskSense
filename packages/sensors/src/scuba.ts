import fs from "node:fs";
import type { Engagement, Finding, MappedControl, SensorHealth, Severity } from "@senseready/schema";
import { assertRepoInScope, assertRepoScope } from "./scope";
import { newId, nowIso, redact, stripBom } from "./util";

export function scubaHealth(): SensorHealth {
  return {
    id: "scuba",
    label: "CISA SCuBA",
    status: "ready",
    detail:
      "Ingest-only. Import a ScubaGear (M365) ScubaResults.json. Failing SHALL/SHOULD baseline policies become control gaps. SenseReady does not assess a live tenant.",
  };
}

export type ScubaSummary = {
  policies: number;
  failures: number;
  warnings: number;
  passes: number;
  tenant: string;
};

export function ingestScuba(options: {
  engagement: Engagement;
  reportPath: string;
}): { findings: Finding[]; artifactPath: string; summary: ScubaSummary } {
  assertRepoScope(options.engagement);
  const artifactPath = assertRepoInScope(options.reportPath, options.engagement.scope);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`SCuBA report not found: ${artifactPath}`);
  }
  const raw = fs.readFileSync(artifactPath, "utf8");
  return parseScubaResults(raw, options.engagement.id, artifactPath);
}

/**
 * Parse a ScubaGear (M365) or ScubaGoggles (Google) ScubaResults.json. Only
 * non-passing policies are surfaced as findings; pass/omit counts are kept in
 * the summary so the run still records overall coverage.
 */
/** Reuse the ScubaResults walker for either ScubaGear (M365) or ScubaGoggles (Google). */
export type ScubaOptions = {
  source?: string;
  platformTag?: string;
  controlMap?: Record<string, MappedControl>;
  fallbackControl?: MappedControl;
};

export function parseScubaResults(
  raw: string,
  engagementId: string,
  artifactPath: string,
  options: ScubaOptions = {},
): { findings: Finding[]; artifactPath: string; summary: ScubaSummary } {
  // ScubaGear runs under PowerShell and frequently emits UTF-8 with a BOM.
  const parsed = JSON.parse(stripBom(raw.trim())) as Record<string, unknown>;
  if (!parsed || typeof parsed !== "object" || !(parsed.Results ?? parsed.results)) {
    throw new Error("Not a recognized SCuBA ScubaResults.json: missing a 'Results' object.");
  }
  const tenant = extractTenant(parsed);
  const controls = extractControls(parsed);

  let failures = 0;
  let warnings = 0;
  let passes = 0;
  const findings: Finding[] = [];

  for (const control of controls) {
    const result = String(control.result ?? "").toLowerCase();
    if (result === "pass") {
      passes += 1;
      continue;
    }
    const isFailure = result === "fail";
    const isWarning = result === "warning" || result === "warn";
    if (!isFailure && !isWarning) {
      // Omit / N/A / Error / Not-Implemented are not scored as gaps.
      continue;
    }
    if (isFailure) failures += 1;
    if (isWarning) warnings += 1;

    findings.push(controlToFinding(control, tenant, engagementId, artifactPath, options));
  }

  return {
    findings,
    artifactPath,
    summary: { policies: controls.length, failures, warnings, passes, tenant },
  };
}

type ScubaControl = {
  id: string;
  requirement: string;
  result: string;
  criticality: string;
  details: string;
  product: string;
};

function extractControls(parsed: Record<string, unknown>): ScubaControl[] {
  const results = parsed.Results ?? parsed.results;
  const controls: ScubaControl[] = [];
  if (!results || typeof results !== "object") return controls;

  for (const groups of Object.values(results as Record<string, unknown>)) {
    const items = Array.isArray(groups) ? groups : [groups];
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      const record = item as Record<string, unknown>;
      const nested = record.Controls ?? record.controls;
      if (Array.isArray(nested)) {
        for (const control of nested) {
          const normalized = normalizeControl(control);
          if (normalized) controls.push(normalized);
        }
      } else {
        const normalized = normalizeControl(record);
        if (normalized) controls.push(normalized);
      }
    }
  }
  return controls;
}

function normalizeControl(value: unknown): ScubaControl | null {
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;
  const id = String(record["Control ID"] ?? record.ControlID ?? record.id ?? "").trim();
  if (!id) return null;
  return {
    id,
    requirement: stripHtml(String(record.Requirement ?? record.requirement ?? "")),
    result: String(record.Result ?? record.result ?? ""),
    criticality: String(record.Criticality ?? record.criticality ?? ""),
    details: stripHtml(String(record.Details ?? record.details ?? "")),
    product: productToken(id),
  };
}

function controlToFinding(
  control: ScubaControl,
  tenant: string,
  engagementId: string,
  artifactPath: string,
  options: ScubaOptions = {},
): Finding {
  const severity = severityFor(control.result, control.criticality);
  const requirement = control.requirement || "SCuBA baseline policy is not met.";
  const description = control.details
    ? `${requirement} ${control.details}`.trim()
    : requirement;
  const source = options.source ?? "scuba";
  const platformTag = options.platformTag ?? "m365";
  return {
    id: newId("fnd"),
    engagementId,
    source,
    severity,
    title: `${control.id}: ${truncate(requirement, 140)}`,
    description,
    asset: `${tenant} · ${control.product}`,
    cwe: [],
    cve: [],
    tags: [
      source,
      platformTag,
      control.product.toLowerCase(),
      control.criticality.toLowerCase(),
      control.id.toLowerCase(),
    ].filter(Boolean),
    evidenceRef: artifactPath,
    observedAt: nowIso(),
    raw: redact({ ...control, tenant }),
    mappedControls: [mapScubaControl(control.product, options.controlMap, options.fallbackControl)],
    createdAt: nowIso(),
  };
}

// Baseline-policy gaps are configuration exposures, not actively-exploited
// vulnerabilities, so severity intentionally tops out at "high" for a failing
// SHALL (rather than "critical"). Warnings map to "low".
function severityFor(result: string, criticality: string): Severity {
  const crit = criticality.toLowerCase();
  if (result.toLowerCase() === "fail") {
    if (crit.includes("shall")) return "high";
    if (crit.includes("should")) return "medium";
    return "medium";
  }
  return "low";
}

/**
 * Baseline product group (from the Control ID, e.g. MS.AAD.1.1v1 -> AAD)
 * mapped to a CIS Controls v8 / NIST CSF 2.0 / ISO 27001:2022 control. The
 * planner honors these pre-set mappings, so SCuBA gaps land on precise
 * controls instead of the generic fallback.
 */
export const SCUBA_CONTROL_MAP: Record<string, MappedControl> = {
  AAD: {
    cis: "CIS 6.5",
    nist: "PR.AA-03",
    iso: "A.8.5",
    title: "Cloud identity and MFA baseline",
    rationale: "A CISA SCuBA Entra ID (Azure AD) policy is below the secure baseline.",
    treatment:
      "Apply the SCuBA Entra ID baseline: enforce phishing-resistant MFA, block legacy authentication, and constrain privileged roles, then re-run ScubaGear to confirm.",
  },
  EXO: {
    cis: "CIS 9.5",
    nist: "PR.PS-01",
    iso: "A.8.9",
    title: "Email authentication and anti-phishing baseline",
    rationale: "A CISA SCuBA Exchange Online policy (SPF/DKIM/DMARC or mail flow) is below the baseline.",
    treatment:
      "Publish SPF, DKIM, and a DMARC p=reject record, enable the SCuBA-recommended mail-flow protections, and re-run ScubaGear.",
  },
  DEFENDER: {
    cis: "CIS 9.7",
    nist: "DE.CM-09",
    iso: "A.8.7",
    title: "Microsoft Defender threat protection baseline",
    rationale: "A CISA SCuBA Microsoft Defender for Office 365 policy is below the baseline.",
    treatment:
      "Enable the SCuBA-recommended Defender preset security policies (Safe Links, Safe Attachments, anti-phishing) and re-run ScubaGear.",
  },
  SHAREPOINT: {
    cis: "CIS 3.3",
    nist: "PR.AA-05",
    iso: "A.8.3",
    title: "Cloud data sharing and access baseline",
    rationale: "A CISA SCuBA SharePoint/OneDrive external-sharing or access policy is below the baseline.",
    treatment:
      "Restrict external sharing to the SCuBA baseline, require authentication for shared links, and re-run ScubaGear.",
  },
  ONEDRIVE: {
    cis: "CIS 3.3",
    nist: "PR.AA-05",
    iso: "A.8.3",
    title: "Cloud data sharing and access baseline",
    rationale: "A CISA SCuBA SharePoint/OneDrive external-sharing or access policy is below the baseline.",
    treatment:
      "Restrict external sharing to the SCuBA baseline, require authentication for shared links, and re-run ScubaGear.",
  },
  TEAMS: {
    cis: "CIS 4.8",
    nist: "PR.PS-01",
    iso: "A.8.9",
    title: "Collaboration platform configuration baseline",
    rationale: "A CISA SCuBA Microsoft Teams external-access or meeting policy is below the baseline.",
    treatment:
      "Apply the SCuBA Teams baseline for external access, anonymous join, and meeting controls, then re-run ScubaGear.",
  },
  POWERPLATFORM: {
    cis: "CIS 4.2",
    nist: "PR.PS-01",
    iso: "A.8.9",
    title: "Low-code platform governance baseline",
    rationale: "A CISA SCuBA Power Platform governance or DLP policy is below the baseline.",
    treatment:
      "Enable tenant isolation and DLP policies per the SCuBA Power Platform baseline and re-run ScubaGear.",
  },
  POWERBI: {
    cis: "CIS 4.3",
    nist: "PR.PS-01",
    iso: "A.8.9",
    title: "Analytics platform governance baseline",
    rationale: "A CISA SCuBA Power BI tenant policy is below the baseline.",
    treatment:
      "Restrict Power BI external sharing and publish-to-web per the SCuBA baseline and re-run ScubaGear.",
  },
};

export const SCUBA_FALLBACK_CONTROL: MappedControl = {
  cis: "CIS 4.1",
  nist: "PR.PS-01",
  iso: "A.8.9",
  title: "Cloud service secure configuration baseline",
  rationale: "A CISA SCuBA cloud policy is below the secure baseline.",
  treatment:
    "Apply the relevant SCuBA baseline setting, document any operational deviation, and re-run the assessment tool to confirm.",
};

export function mapScubaControl(
  product: string,
  controlMap: Record<string, MappedControl> = SCUBA_CONTROL_MAP,
  fallback: MappedControl = SCUBA_FALLBACK_CONTROL,
): MappedControl {
  return controlMap[product.toUpperCase()] ?? fallback;
}

function productToken(controlId: string): string {
  // MS.AAD.1.1v1 -> AAD ; GWS.GMAIL.1.1v0.1 -> GMAIL
  const parts = controlId.split(".");
  return (parts[1] ?? parts[0] ?? "unknown").toUpperCase();
}

function extractTenant(parsed: Record<string, unknown>): string {
  const metadata =
    (parsed.MetaData as Record<string, unknown> | undefined) ??
    (parsed.Metadata as Record<string, unknown> | undefined) ??
    (parsed.ReportMetadata as Record<string, unknown> | undefined) ??
    {};
  const candidate =
    metadata.DisplayName ??
    metadata.TenantDisplayName ??
    metadata.Tenant ??
    metadata.TenantId ??
    metadata.tenant ??
    "";
  const value = String(candidate).trim();
  return value || "Microsoft 365 tenant";
}

function stripHtml(value: string): string {
  return value
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}
