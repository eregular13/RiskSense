import { CONTAINER_SECURITY, SECURE_CONFIG } from "./common-controls";
import { buildFinding, normalizeToolSeverity, type IngestResult, type ReportSensor } from "./ingest";
import { stripBom } from "./util";

/**
 * Trivy emits a structured JSON document with `Results[]`, each holding
 * `Vulnerabilities[]` (image CVEs) and/or `Misconfigurations[]` (IaC/config).
 */
export function parseTrivy(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const parsed = JSON.parse(stripBom(raw.trim())) as Record<string, unknown>;
  const results = (parsed.Results ?? parsed.results) as unknown;
  if (!Array.isArray(results)) {
    throw new Error("Not a recognized Trivy report: missing a 'Results' array.");
  }

  let vulns = 0;
  let misconfigs = 0;
  const findings = [];

  for (const entry of results) {
    if (!entry || typeof entry !== "object") continue;
    const result = entry as Record<string, unknown>;
    const target = String(result.Target ?? result.target ?? "image");

    for (const item of asArray(result.Vulnerabilities ?? result.vulnerabilities)) {
      const v = item as Record<string, unknown>;
      const id = String(v.VulnerabilityID ?? v.id ?? "");
      if (!id) continue;
      vulns += 1;
      const pkg = String(v.PkgName ?? v.pkgName ?? "");
      const installed = String(v.InstalledVersion ?? "");
      const fixed = String(v.FixedVersion ?? "");
      findings.push(
        buildFinding({
          ctx,
          source: "trivy",
          severity: normalizeToolSeverity(v.Severity ?? v.severity),
          title: `${id} in ${pkg || target}`,
          description:
            String(v.Title ?? v.Description ?? "Vulnerable package in a container image.") +
            (installed ? ` Installed ${installed}.` : "") +
            (fixed ? ` Fixed in ${fixed}.` : " No fixed version available."),
          asset: target,
          cve: id.toUpperCase().startsWith("CVE-") ? [id.toUpperCase()] : [],
          tags: ["trivy", "container", "image-vuln", pkg.toLowerCase()].filter(Boolean),
          mappedControls: [CONTAINER_SECURITY],
          raw: v,
        }),
      );
    }

    for (const item of asArray(result.Misconfigurations ?? result.misconfigurations)) {
      const m = item as Record<string, unknown>;
      const id = String(m.ID ?? m.id ?? "");
      const status = String(m.Status ?? m.status ?? "FAIL").toUpperCase();
      if (!id || status === "PASS") continue;
      misconfigs += 1;
      findings.push(
        buildFinding({
          ctx,
          source: "trivy",
          severity: normalizeToolSeverity(m.Severity ?? m.severity),
          title: `${id}: ${String(m.Title ?? "Container misconfiguration")}`,
          description:
            String(m.Description ?? "A container/image configuration check failed.") +
            (m.Resolution ? ` ${String(m.Resolution)}` : ""),
          asset: target,
          tags: ["trivy", "container", "misconfig"],
          mappedControls: [SECURE_CONFIG],
          raw: m,
        }),
      );
    }
  }

  return { findings, summary: { vulnerabilities: vulns, misconfigurations: misconfigs } };
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export const trivySensor: ReportSensor = {
  id: "trivy",
  label: "Trivy (Containers)",
  detail:
    "Ingest-only. Import a Trivy JSON report (container/image vulnerabilities and misconfigurations). Findings map to container-security and secure-configuration controls.",
  fixture: "lab/fixtures/trivy/trivy-report.json",
  parse: parseTrivy,
  summaryMessage: (s) => `Trivy: ${s.vulnerabilities} image vulnerabilities, ${s.misconfigurations} misconfigurations`,
  cisControls: ["4", "7", "16"],
};
