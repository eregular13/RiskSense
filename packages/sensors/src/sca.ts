import { SUPPLY_CHAIN } from "./common-controls";
import { buildFinding, normalizeToolSeverity, type IngestResult, type ReportSensor } from "./ingest";
import { stripBom } from "./util";

/**
 * OSV-Scanner emits `results[].packages[]` where each package has a
 * `package { name, ecosystem, version }` and `vulnerabilities[]` (+ optional
 * `groups[].max_severity`). A flat `{ vulnerabilities: [...] }` shape is also
 * accepted.
 */
export function parseSca(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const parsed = JSON.parse(stripBom(raw.trim())) as Record<string, unknown>;
  const findings = [];
  let count = 0;

  const results = parsed.results;
  if (Array.isArray(results)) {
    for (const source of results) {
      const src = source as Record<string, unknown>;
      const path = String((src.source as Record<string, unknown>)?.path ?? src.path ?? "dependencies");
      for (const pkgEntry of asArray(src.packages)) {
        const pkgObj = pkgEntry as Record<string, unknown>;
        const pkg = (pkgObj.package as Record<string, unknown>) ?? {};
        const name = String(pkg.name ?? "");
        const version = String(pkg.version ?? "");
        const ecosystem = String(pkg.ecosystem ?? "");
        const maxSeverity = pickGroupSeverity(pkgObj.groups);
        for (const vuln of asArray(pkgObj.vulnerabilities)) {
          count += 1;
          findings.push(scaFinding(ctx, vuln as Record<string, unknown>, name, version, ecosystem, path, maxSeverity));
        }
      }
    }
  } else if (Array.isArray(parsed.vulnerabilities)) {
    for (const vuln of parsed.vulnerabilities) {
      count += 1;
      const v = vuln as Record<string, unknown>;
      findings.push(scaFinding(ctx, v, String(v.package ?? v.pkg ?? ""), String(v.version ?? ""), "", "dependencies", ""));
    }
  } else {
    throw new Error("Not a recognized OSV/SCA report: expected 'results[].packages[]' or a 'vulnerabilities' array.");
  }

  return { findings, summary: { vulnerabilities: count } };
}

function scaFinding(
  ctx: { engagementId: string; artifactPath: string },
  vuln: Record<string, unknown>,
  name: string,
  version: string,
  ecosystem: string,
  path: string,
  groupSeverity: string,
) {
  const id = String(vuln.id ?? vuln.aliases ?? "advisory");
  const summary = String(vuln.summary ?? vuln.details ?? "A dependency has a known vulnerability.");
  const severity = normalizeToolSeverity(groupSeverity || vuln.severity || extractCvss(vuln));
  const isCve = /^CVE-/i.test(id);
  return buildFinding({
    ctx,
    source: "sca",
    severity,
    title: `${id} in ${name || "dependency"}${version ? `@${version}` : ""}`,
    description: `${summary} (${ecosystem || "package"} dependency in ${path}).`,
    asset: [ecosystem, `${name}${version ? `@${version}` : ""}`].filter(Boolean).join(" · ") || path,
    cve: isCve ? [id.toUpperCase()] : [],
    tags: ["sca", "dependency", ecosystem.toLowerCase()].filter(Boolean),
    mappedControls: [SUPPLY_CHAIN],
    raw: vuln,
  });
}

function pickGroupSeverity(groups: unknown): string {
  if (!Array.isArray(groups)) return "";
  for (const group of groups) {
    const max = (group as Record<string, unknown>)?.max_severity ?? (group as Record<string, unknown>)?.maxSeverity;
    if (max) return String(max);
  }
  return "";
}

function extractCvss(vuln: Record<string, unknown>): string {
  const severity = vuln.severity;
  if (Array.isArray(severity) && severity.length) {
    const score = (severity[0] as Record<string, unknown>)?.score;
    if (score) return String(score);
  }
  return "";
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export const scaSensor: ReportSensor = {
  id: "sca",
  label: "SCA / dependencies (OSV)",
  detail:
    "Ingest-only. Import an OSV-Scanner / SCA JSON report of vulnerable dependencies. Findings map to software-supply-chain controls.",
  fixture: "lab/fixtures/sca/osv-scanner.json",
  parse: parseSca,
  summaryMessage: (s) => `SCA: ${s.vulnerabilities} vulnerable dependencies`,
  cisControls: ["2", "16"],
};
