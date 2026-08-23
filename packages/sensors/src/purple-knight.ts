import fs from "node:fs";
import type { Engagement, Finding, MappedControl, SensorHealth, Severity } from "@senseready/schema";
import { assertRepoInScope, assertRepoScope } from "./scope";
import { newId, nowIso, redact } from "./util";

export function purpleKnightHealth(): SensorHealth {
  return {
    id: "purple_knight",
    label: "Purple Knight (AD)",
    status: "ready",
    detail:
      "Ingest-only. Import a Semperis Purple Knight indicator export (CSV checklist or JSON). Failed Active Directory / Entra ID indicators of exposure and compromise become control gaps. SenseReady does not query a live directory.",
  };
}

export type PurpleKnightSummary = {
  indicators: number;
  failed: number;
  passed: number;
  iocs: number;
  forest: string;
};

export function ingestPurpleKnight(options: {
  engagement: Engagement;
  reportPath: string;
}): { findings: Finding[]; artifactPath: string; summary: PurpleKnightSummary } {
  assertRepoScope(options.engagement);
  const artifactPath = assertRepoInScope(options.reportPath, options.engagement.scope);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`Purple Knight report not found: ${artifactPath}`);
  }
  const raw = fs.readFileSync(artifactPath, "utf8");
  return parsePurpleKnight(raw, options.engagement.id, artifactPath);
}

/**
 * Parse a Purple Knight indicator export. Purple Knight emits an HTML report
 * and an Excel checklist (no native JSON), so the authentic artifact is the
 * checklist saved as CSV; a JSON array of indicators is also accepted for
 * pipeline exports. Only failed indicators become findings; passed indicators
 * are kept as counts in the summary.
 */
export function parsePurpleKnight(
  raw: string,
  engagementId: string,
  artifactPath: string,
): { findings: Finding[]; artifactPath: string; summary: PurpleKnightSummary } {
  const trimmed = raw.trim();
  const records = trimmed.startsWith("{") || trimmed.startsWith("[") ? parseJson(trimmed) : parseCsv(trimmed);

  let failed = 0;
  let passed = 0;
  let iocs = 0;
  let forest = "Active Directory";
  const findings: Finding[] = [];

  for (const record of records) {
    const indicator = normalizeIndicator(record);
    if (!indicator) continue;
    if (indicator.forest) forest = indicator.forest;

    if (indicator.status === "passed") {
      passed += 1;
      continue;
    }
    if (indicator.status !== "failed") continue; // skip not-run / not-relevant / not-selected
    failed += 1;
    if (indicator.type === "ioc") iocs += 1;
    findings.push(indicatorToFinding(indicator, engagementId, artifactPath));
  }

  return {
    findings,
    artifactPath,
    summary: { indicators: failed + passed, failed, passed, iocs, forest },
  };
}

type PkIndicator = {
  name: string;
  category: string;
  severity: string;
  status: "failed" | "passed" | "unknown";
  type: "ioe" | "ioc";
  description: string;
  remediation: string;
  affected: number;
  framework: string;
  forest: string;
};

function normalizeIndicator(record: Record<string, string>): PkIndicator | null {
  const get = (...keys: string[]): string => {
    for (const key of keys) {
      const value = record[key.toLowerCase()];
      if (value !== undefined && value !== "") return value;
    }
    return "";
  };

  const name = get("indicator", "indicator name", "name", "title", "check");
  if (!name) return null;

  const affectedRaw = get("affected objects", "affected", "objects found", "object count", "results", "count");
  const affected = Number.parseInt(affectedRaw.replace(/[^0-9]/g, ""), 10);
  const typeRaw = get("type", "indicator type", "ioe/ioc").toLowerCase();

  return {
    name,
    category: get("category", "group") || "Active Directory",
    severity: get("severity", "criticality", "risk"),
    status: normalizeStatus(get("status", "result"), Number.isFinite(affected) ? affected : null),
    type: typeRaw.includes("ioc") ? "ioc" : "ioe",
    description: get("description", "details", "summary"),
    remediation: get("remediation", "guidance", "recommendation"),
    affected: Number.isFinite(affected) ? affected : 0,
    framework: get("mitre att&ck", "mitre", "framework", "att&ck"),
    forest: get("forest", "domain", "tenant"),
  };
}

function normalizeStatus(value: string, affected: number | null): "failed" | "passed" | "unknown" {
  const status = value.trim().toLowerCase();
  if (["fail", "failed", "found", "exposed", "true"].includes(status)) return "failed";
  if (["pass", "passed", "ok", "clean", "not found", "false"].includes(status)) return "passed";
  // Fall back to the affected-object count when the export omits a status column.
  if (affected !== null) return affected > 0 ? "failed" : "passed";
  return "unknown";
}

function indicatorToFinding(
  indicator: PkIndicator,
  engagementId: string,
  artifactPath: string,
): Finding {
  const severity = severityFor(indicator.severity);
  const affectedNote = indicator.affected > 0 ? ` ${indicator.affected} affected object(s).` : "";
  const description =
    (indicator.description || "Purple Knight flagged an Active Directory indicator of exposure.") + affectedNote;
  return {
    id: newId("fnd"),
    engagementId,
    source: "purple_knight",
    severity,
    title: indicator.name,
    description: description.trim(),
    asset: `${indicator.forest} · ${indicator.category}`,
    cwe: [],
    cve: [],
    tags: [
      "purple-knight",
      "active-directory",
      categoryKey(indicator.category),
      indicator.severity.toLowerCase(),
      indicator.type,
    ].filter(Boolean),
    evidenceRef: artifactPath,
    observedAt: nowIso(),
    raw: redact({ ...indicator }),
    mappedControls: [mapPurpleKnightControl(indicator.category, indicator.type)],
    createdAt: nowIso(),
  };
}

function severityFor(value: string): Severity {
  const severity = value.trim().toLowerCase();
  if (severity === "critical") return "critical";
  if (severity === "high") return "high";
  if (severity === "medium") return "medium";
  if (severity === "warning" || severity === "low") return "low";
  return "info";
}

/**
 * Purple Knight indicator category mapped to a CIS Controls v8 / NIST CSF 2.0 /
 * ISO 27001:2022 control. Indicators of compromise (IOCs) are routed to a
 * detection/response control regardless of category, since they are evidence of
 * an in-progress attack rather than a hardening gap.
 */
export const PURPLE_KNIGHT_CONTROL_MAP: Record<string, MappedControl> = {
  account: {
    cis: "CIS 5.3",
    nist: "PR.AA-01",
    iso: "A.5.16",
    title: "Active Directory account security",
    rationale: "A Purple Knight account-security indicator (stale, privileged, or weakly configured accounts) failed.",
    treatment:
      "Remediate the flagged accounts per Purple Knight guidance: disable or clean up the objects, tighten password and privilege policies, and re-scan.",
  },
  delegation: {
    cis: "CIS 6.8",
    nist: "PR.AA-05",
    iso: "A.8.2",
    title: "Privileged access and delegation control",
    rationale: "A Purple Knight AD delegation indicator exposes a privilege-escalation path.",
    treatment:
      "Remove or constrain the risky delegation, protect privileged accounts (sensitive/cannot-be-delegated), and re-scan with Purple Knight.",
  },
  infrastructure: {
    cis: "CIS 4.6",
    nist: "PR.PS-01",
    iso: "A.8.9",
    title: "Directory infrastructure hardening",
    rationale: "A Purple Knight AD infrastructure indicator (domain controller hardening, patching, or protocol exposure) failed.",
    treatment:
      "Apply the recommended domain-controller hardening or patch, disable the exposed service/protocol, and re-scan.",
  },
  "group policy": {
    cis: "CIS 4.7",
    nist: "PR.PS-01",
    iso: "A.8.9",
    title: "Group Policy security hardening",
    rationale: "A Purple Knight Group Policy indicator exposes a weak or abusable policy configuration.",
    treatment:
      "Correct the Group Policy setting or delegation per Purple Knight guidance and re-scan.",
  },
  kerberos: {
    cis: "CIS 6.7",
    nist: "PR.AA-02",
    iso: "A.8.5",
    title: "Kerberos authentication hardening",
    rationale: "A Purple Knight Kerberos indicator (KRBTGT hygiene, weak encryption, delegation abuse) failed.",
    treatment:
      "Rotate KRBTGT, enforce AES, remove risky SPNs/delegation per Purple Knight guidance, and re-scan.",
  },
  entra: {
    cis: "CIS 6.5",
    nist: "PR.AA-03",
    iso: "A.8.5",
    title: "Hybrid identity hardening",
    rationale: "A Purple Knight Entra ID / hybrid indicator exposes an identity or federation weakness.",
    treatment:
      "Apply the recommended Entra ID hardening (privileged roles, sync, MFA) per Purple Knight guidance and re-scan.",
  },
  okta: {
    cis: "CIS 6.5",
    nist: "PR.AA-03",
    iso: "A.8.5",
    title: "Identity provider hardening",
    rationale: "A Purple Knight Okta indicator exposes an identity-provider weakness.",
    treatment:
      "Apply the recommended Okta hardening per Purple Knight guidance and re-scan.",
  },
};

export const PURPLE_KNIGHT_IOC_CONTROL: MappedControl = {
  cis: "CIS 8.11",
  nist: "DE.AE-02",
  iso: "A.5.25",
  title: "Active Directory compromise detection and response",
  rationale: "A Purple Knight indicator of compromise (IOC) suggests an in-progress or prior attack in the directory.",
  treatment:
    "Treat as a potential incident: investigate the affected objects, preserve evidence, and engage incident response before remediation.",
};

export const PURPLE_KNIGHT_FALLBACK_CONTROL: MappedControl = {
  cis: "CIS 4.1",
  nist: "PR.PS-01",
  iso: "A.8.9",
  title: "Secure configuration baseline",
  rationale: "A Purple Knight indicator is below the secure baseline.",
  treatment:
    "Apply the recommended remediation for the flagged indicator and re-run Purple Knight to confirm.",
};

export function mapPurpleKnightControl(category: string, type: "ioe" | "ioc" = "ioe"): MappedControl {
  if (type === "ioc") return PURPLE_KNIGHT_IOC_CONTROL;
  return PURPLE_KNIGHT_CONTROL_MAP[categoryKey(category)] ?? PURPLE_KNIGHT_FALLBACK_CONTROL;
}

function categoryKey(category: string): string {
  const value = category.toLowerCase();
  if (value.includes("account")) return "account";
  if (value.includes("delegation")) return "delegation";
  if (value.includes("infrastructure")) return "infrastructure";
  if (value.includes("group policy") || value.includes("gpo")) return "group policy";
  if (value.includes("kerberos")) return "kerberos";
  if (value.includes("entra") || value.includes("azure") || value.includes("aad") || value.includes("hybrid")) {
    return "entra";
  }
  if (value.includes("okta")) return "okta";
  return value.trim();
}

function parseJson(raw: string): Record<string, string>[] {
  const parsed = JSON.parse(raw) as unknown;
  const rows = Array.isArray(parsed)
    ? parsed
    : extractArray(parsed as Record<string, unknown>);
  return rows
    .filter((row): row is Record<string, unknown> => Boolean(row) && typeof row === "object")
    .map((row) => {
      const out: Record<string, string> = {};
      for (const [key, value] of Object.entries(row)) {
        out[key.toLowerCase()] = value == null ? "" : String(value);
      }
      return out;
    });
}

function extractArray(obj: Record<string, unknown>): unknown[] {
  for (const key of ["indicators", "findings", "results", "items"]) {
    if (Array.isArray(obj[key])) return obj[key] as unknown[];
  }
  return [];
}

/** Minimal RFC 4180 CSV parser (handles quoted fields, embedded commas/newlines, and "" escaping). */
export function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = [];
  let field = "";
  let row: string[] = [];
  let inQuotes = false;
  const pushField = () => {
    row.push(field);
    field = "";
  };
  const pushRow = () => {
    pushField();
    rows.push(row);
    row = [];
  };

  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (inQuotes) {
      if (char === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += char;
      }
    } else if (char === '"') {
      inQuotes = true;
    } else if (char === ",") {
      pushField();
    } else if (char === "\n") {
      pushRow();
    } else if (char === "\r") {
      // ignore; handled by the following \n
    } else {
      field += char;
    }
  }
  if (field !== "" || row.length) pushRow();

  const dataRows = rows.filter((cells) => cells.some((cell) => cell.trim() !== ""));
  if (!dataRows.length) return [];
  const headers = dataRows[0]!.map((header) => header.trim().toLowerCase());
  return dataRows.slice(1).map((cells) => {
    const record: Record<string, string> = {};
    headers.forEach((header, index) => {
      record[header] = (cells[index] ?? "").trim();
    });
    return record;
  });
}
