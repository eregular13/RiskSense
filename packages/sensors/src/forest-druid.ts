import fs from "node:fs";
import type { Engagement, Finding, MappedControl, SensorHealth, Severity } from "@senseready/schema";
import { assertRepoInScope, assertRepoScope } from "./scope";
import { parseCsv } from "./purple-knight";
import { newId, nowIso, redact } from "./util";

export function forestDruidHealth(): SensorHealth {
  return {
    id: "forest_druid",
    label: "Forest Druid (Tier 0)",
    status: "ready",
    detail:
      "Ingest-only. Import a Semperis Forest Druid attack-path export (CSV or JSON) of non-Tier 0 principals with privilege-escalation paths into Tier 0. SenseReady does not query a live directory.",
  };
}

export type ForestDruidSummary = {
  paths: number;
  risky: number;
  approved: number;
  forest: string;
};

export function ingestForestDruid(options: {
  engagement: Engagement;
  reportPath: string;
}): { findings: Finding[]; artifactPath: string; summary: ForestDruidSummary } {
  assertRepoScope(options.engagement);
  const artifactPath = assertRepoInScope(options.reportPath, options.engagement.scope);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`Forest Druid report not found: ${artifactPath}`);
  }
  const raw = fs.readFileSync(artifactPath, "utf8");
  return parseForestDruid(raw, options.engagement.id, artifactPath);
}

/**
 * Parse a Forest Druid Tier 0 attack-path export. Each row is a control /
 * privilege-escalation relationship from a non-Tier 0 principal into a Tier 0
 * asset. Paths triaged as legitimate Tier 0 ("approved") are excluded and kept
 * as a count; everything else (paths to close or to monitor) becomes a finding.
 */
export function parseForestDruid(
  raw: string,
  engagementId: string,
  artifactPath: string,
): { findings: Finding[]; artifactPath: string; summary: ForestDruidSummary } {
  const trimmed = raw.trim();
  const rows = trimmed.startsWith("{") || trimmed.startsWith("[") ? parseJson(trimmed) : parseCsv(trimmed);

  let risky = 0;
  let approved = 0;
  let forest = "Active Directory";
  const findings: Finding[] = [];

  for (const row of rows) {
    const path = normalizePath(row);
    if (!path) continue;
    if (path.forest) forest = path.forest;

    if (path.disposition === "approved") {
      approved += 1;
      continue;
    }
    risky += 1;
    findings.push(pathToFinding(path, engagementId, artifactPath));
  }

  return {
    findings,
    artifactPath,
    summary: { paths: risky + approved, risky, approved, forest },
  };
}

type Tier0Path = {
  principal: string;
  principalType: string;
  edge: string;
  target: string;
  hops: number;
  disposition: "close" | "monitor" | "approved";
  forest: string;
  notes: string;
};

function normalizePath(record: Record<string, string>): Tier0Path | null {
  const get = (...keys: string[]): string => {
    for (const key of keys) {
      const value = record[key.toLowerCase()];
      if (value !== undefined && value !== "") return value;
    }
    return "";
  };

  const principal = get("principal", "source", "object", "name", "from", "source object");
  const target = get("target", "tier 0 asset", "tier0 asset", "to", "target object", "destination");
  if (!principal || !target) return null;

  const hopsRaw = get("hops", "distance", "depth", "path length");
  const hops = Number.parseInt(hopsRaw.replace(/[^0-9]/g, ""), 10);

  return {
    principal,
    principalType: get("object type", "principal type", "type", "source type") || "Object",
    edge: get("relationship", "edge", "permission", "access", "right", "control"),
    target,
    hops: Number.isFinite(hops) && hops > 0 ? hops : 1,
    disposition: normalizeDisposition(get("classification", "disposition", "decision", "status", "action")),
    forest: get("forest", "domain", "tenant"),
    notes: get("notes", "comment", "description"),
  };
}

function normalizeDisposition(value: string): "close" | "monitor" | "approved" {
  const disposition = value.trim().toLowerCase();
  if (["tier0", "tier 0", "approved", "legitimate", "accept", "accepted", "add", "keep"].includes(disposition)) {
    return "approved";
  }
  if (["monitor", "review", "necessary", "investigate", "watch"].includes(disposition)) return "monitor";
  // Default: Forest Druid exports the remediation list, so an unclassified path is one to close.
  return "close";
}

const DANGEROUS_EDGES = new Set([
  "genericall",
  "allextendedrights",
  "writedacl",
  "writeowner",
  "owns",
  "owner",
  "fullcontrol",
]);
const PRIVILEGE_EDGES = new Set([
  "genericwrite",
  "writeproperty",
  "addmember",
  "addself",
  "memberof",
  "writespn",
  "forcechangepassword",
  "addkeycredentiallink",
  "writeaccountrestrictions",
]);
const CREDENTIAL_EDGES = new Set(["readlapspassword", "readgmsapassword", "synclapspassword"]);

const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];

function pathToFinding(path: Tier0Path, engagementId: string, artifactPath: string): Finding {
  const severity = severityFor(path);
  const edgeLabel = path.edge || "control";
  const hopLabel = path.hops > 1 ? ` (${path.hops} hops)` : "";
  const description =
    `${path.principalType} "${path.principal}" has a ${edgeLabel} privilege-escalation path into Tier 0 asset "${path.target}"${hopLabel}. ` +
    (path.disposition === "monitor"
      ? "Flagged to monitor: confirm the access is required and track it."
      : "Flagged to close: the path violates the administrative tiering model.") +
    (path.notes ? ` ${path.notes}` : "");
  return {
    id: newId("fnd"),
    engagementId,
    source: "forest_druid",
    severity,
    title: `${path.principal} → ${edgeLabel} → ${path.target} (Tier 0)`,
    description: description.trim(),
    asset: `${path.forest} · Tier 0`,
    cwe: [],
    cve: [],
    tags: [
      "forest-druid",
      "active-directory",
      "tier0",
      "attack-path",
      edgeLabel.toLowerCase(),
      path.disposition,
    ].filter(Boolean),
    evidenceRef: artifactPath,
    observedAt: nowIso(),
    raw: redact({ ...path }),
    mappedControls: [mapForestDruidControl(path.edge)],
    createdAt: nowIso(),
  };
}

function severityFor(path: Tier0Path): Severity {
  const edge = path.edge.toLowerCase();
  let base: Severity = "medium";
  if (DANGEROUS_EDGES.has(edge)) base = "critical";
  else if (CREDENTIAL_EDGES.has(edge) || PRIVILEGE_EDGES.has(edge)) base = "high";

  let rank = SEVERITY_ORDER.indexOf(base);
  if (path.hops > 1) rank -= 1; // indirect paths are less immediately exploitable
  if (path.disposition === "monitor") rank -= 1; // accepted-but-watched paths are lower priority
  rank = Math.max(1, Math.min(SEVERITY_ORDER.length - 1, rank)); // floor at "low"
  return SEVERITY_ORDER[rank]!;
}

/**
 * Every Forest Druid finding is a violation of the administrative tiering model,
 * so paths map to a privileged-access (Tier 0) control. Credential-read edges
 * (LAPS/gMSA) additionally implicate privileged-credential protection.
 */
export const FOREST_DRUID_TIER0_CONTROL: MappedControl = {
  cis: "CIS 5.4",
  nist: "PR.AA-05",
  iso: "A.8.2",
  title: "Privileged access tiering (Tier 0 protection)",
  rationale:
    "A non-Tier 0 principal has a privilege-escalation path into a Tier 0 asset, violating the administrative tiering model.",
  treatment:
    "Review the path: either promote the principal into a managed Tier 0, or remove the excessive permission/membership to close the path, then re-run Forest Druid.",
};

export const FOREST_DRUID_CREDENTIAL_CONTROL: MappedControl = {
  cis: "CIS 5.5",
  nist: "PR.AA-01",
  iso: "A.8.5",
  title: "Privileged credential exposure control",
  rationale:
    "A principal can read a privileged credential (LAPS/gMSA) that grants a path into Tier 0.",
  treatment:
    "Restrict who can read the LAPS/gMSA secret to Tier 0 administrators, rotate the exposed credential, and re-run Forest Druid.",
};

export function mapForestDruidControl(edge: string): MappedControl {
  return CREDENTIAL_EDGES.has(edge.trim().toLowerCase())
    ? FOREST_DRUID_CREDENTIAL_CONTROL
    : FOREST_DRUID_TIER0_CONTROL;
}

function parseJson(raw: string): Record<string, string>[] {
  const parsed = JSON.parse(raw) as unknown;
  const rows = Array.isArray(parsed) ? parsed : extractArray(parsed as Record<string, unknown>);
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
  for (const key of ["paths", "relationships", "results", "findings", "items", "edges"]) {
    if (Array.isArray(obj[key])) return obj[key] as unknown[];
  }
  return [];
}
