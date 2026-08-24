import type { Severity } from "@senseready/schema";
import { PRIVILEGED_ACCESS_TIERING } from "./common-controls";
import { buildFinding, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter, parseCsvRecords, parseJsonRecords, stripBom } from "./util";

const DANGEROUS_EDGES = new Set([
  "genericall",
  "allextendedrights",
  "writedacl",
  "writeowner",
  "owns",
  "dcsync",
  "synclapspassword",
]);
const PRIVILEGE_EDGES = new Set([
  "genericwrite",
  "addmember",
  "addself",
  "forcechangepassword",
  "addkeycredentiallink",
  "writespn",
  "readlapspassword",
  "readgmsapassword",
]);
const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];

/**
 * BloodHound is outside-in attack-path analysis (complementing Forest Druid's
 * inside-out Tier 0 view). Accepts a CSV/JSON export of attack-path edges:
 * `source -> edge -> target` with an optional path length.
 */
export function parseBloodHound(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const trimmed = stripBom(raw.trim());
  const rows =
    trimmed.startsWith("{") || trimmed.startsWith("[")
      ? parseJsonRecords(raw, ["paths", "edges", "results", "findings"])
      : parseCsvRecords(raw, { headerHints: ["source", "principal", "edge", "target", "relationship"] });

  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const source = get("source", "principal", "from", "start node", "startnode");
    const target = get("target", "to", "end node", "endnode", "tier 0", "tier0");
    if (!source || !target) continue;
    recognized += 1;
    const edge = get("edge", "edgetype", "edge type", "relationship", "type") || "control";
    const hopsRaw = get("pathlength", "path length", "hops", "cost");
    const hops = Number.parseInt(hopsRaw.replace(/[^0-9]/g, ""), 10);

    findings.push(
      buildFinding({
        ctx,
        source: "bloodhound",
        severity: severityFor(edge, Number.isFinite(hops) && hops > 0 ? hops : 1),
        title: `${source} → ${edge} → ${target}`,
        description:
          `BloodHound found an attack path: "${source}" can reach "${target}" via ${edge}` +
          (Number.isFinite(hops) && hops > 1 ? ` in ${hops} hops.` : ".") +
          " Review and prune the path to reduce the attack surface toward privileged assets.",
        asset: `${get("forest", "domain") || "Active Directory"} · ${target}`,
        tags: ["bloodhound", "active-directory", "attack-path", edge.toLowerCase()].filter(Boolean),
        mappedControls: [PRIVILEGED_ACCESS_TIERING],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized BloodHound export: 'Source' and 'Target' columns/fields are required.");
  }

  return { findings, summary: { paths: findings.length } };
}

function severityFor(edge: string, hops: number): Severity {
  const key = edge.trim().toLowerCase();
  let base: Severity = "medium";
  if (DANGEROUS_EDGES.has(key)) base = "critical";
  else if (PRIVILEGE_EDGES.has(key)) base = "high";
  let rank = SEVERITY_ORDER.indexOf(base);
  if (hops > 2) rank -= 1;
  rank = Math.max(1, rank);
  return SEVERITY_ORDER[rank]!;
}

export const bloodhoundSensor: ReportSensor = {
  id: "bloodhound",
  label: "BloodHound (AD attack paths)",
  detail:
    "Ingest-only. Import a BloodHound attack-path export (CSV or JSON) of principal → edge → target relationships. Paths toward privileged assets map to privileged-access-tiering controls.",
  fixture: "lab/fixtures/bloodhound/bloodhound-paths.csv",
  parse: parseBloodHound,
  summaryMessage: (s) => `BloodHound: ${s.paths} attack paths`,
  cisControls: ["5", "6"],
};
