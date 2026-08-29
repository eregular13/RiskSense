import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { applyMappings, buildGrcPlan, computePosture } from "@senseready/controls";
import { buildExportBundle, exportPlan as exportToRiskReady } from "@senseready/riskready";
import type { CreateEngagement, Engagement, Finding, GrcPlan, Scope } from "@senseready/schema";
import {
  allSensorHealth,
  assertEngagementRunnable,
  assertTargetInScope,
  assertRepoInScope,
  assertRepoScope,
  cisCoverageForFindings,
  collectSecurityOnion,
  getReportSensor,
  ingestExternal,
  ingestOpenAnt,
  parseNucleiJsonl,
  REPORT_SENSORS,
  runNuclei,
} from "@senseready/sensors";
import {
  getEngagement,
  insertFindings,
  latestPlan,
  listEngagements,
  listExportRuns,
  listFindings,
  listSensorRuns,
  replaceFindingMappings,
  requireEngagement,
  resolveRepoRoot,
  saveEngagement,
  saveExportRun,
  savePlan,
  saveSensorRun,
  sensorArtifactDir,
} from "@senseready/store";

function nowIso(): string {
  return new Date().toISOString();
}

function newId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
}

// Content-derived id so re-ingesting the same report upserts the same rows
// instead of duplicating findings (and inflating the plan/export bundle).
function stableFindingId(finding: Finding): string {
  const key = [
    finding.engagementId,
    finding.source,
    finding.severity,
    finding.title,
    finding.asset,
    finding.description,
    finding.mappedControls.map((control) => control.cis).join(","),
  ].join("\u0000");
  return `fnd_${createHash("sha256").update(key).digest("hex").slice(0, 16)}`;
}

function persistFindings(engagement: Engagement, findings: Finding[]): Finding[] {
  const mapped = applyMappings(findings).map((finding) => ({
    ...finding,
    id: stableFindingId(finding),
  }));
  insertFindings(mapped);
  const nextStatus =
    engagement.status === "exported" ? "exported" : mapped.length ? "collecting" : engagement.status;
  if (nextStatus !== engagement.status) {
    saveEngagement({ ...engagement, status: nextStatus, updatedAt: nowIso() });
  }
  return mapped;
}

export function createEngagement(input: CreateEngagement): Engagement {
  const timestamp = nowIso();
  const engagement: Engagement = {
    id: newId("eng"),
    clientName: input.clientName,
    title: input.title,
    notes: input.notes ?? "",
    status: input.authorization?.acknowledged ? "authorized" : "draft",
    authorization: {
      authorizedBy: input.authorization?.authorizedBy ?? "",
      authorizedAt: input.authorization?.authorizedAt ?? "",
      roeNotes: input.authorization?.roeNotes ?? "",
      acknowledged: input.authorization?.acknowledged ?? false,
    },
    scope: {
      hosts: input.scope?.hosts ?? [],
      cidrs: input.scope?.cidrs ?? [],
      repoPaths: input.scope?.repoPaths ?? [],
    },
    createdAt: timestamp,
    updatedAt: timestamp,
  };
  return saveEngagement(engagement);
}

export function updateEngagement(
  id: string,
  patch: Partial<Pick<Engagement, "clientName" | "title" | "notes" | "scope" | "authorization" | "status">>,
): Engagement {
  const current = requireEngagement(id);
  const next: Engagement = {
    ...current,
    ...patch,
    authorization: patch.authorization ?? current.authorization,
    scope: patch.scope ?? current.scope,
    updatedAt: nowIso(),
  };
  if (patch.authorization?.acknowledged && next.status === "draft") {
    next.status = "authorized";
  }
  return saveEngagement(next);
}

export function setScope(id: string, scope: Scope): Engagement {
  return updateEngagement(id, { scope });
}

export function authorize(
  id: string,
  input: { authorizedBy: string; roeNotes: string; acknowledged: boolean },
): Engagement {
  return updateEngagement(id, {
    authorization: {
      authorizedBy: input.authorizedBy,
      roeNotes: input.roeNotes,
      acknowledged: input.acknowledged,
      authorizedAt: nowIso(),
    },
    status: input.acknowledged ? "authorized" : "draft",
  });
}

function recordRun(input: {
  engagementId: string;
  sensor: string;
  status: "running" | "succeeded" | "failed" | "blocked";
  message: string | null;
  findingCount: number;
  artifactPath: string | null;
}): void {
  saveSensorRun({
    id: newId("run"),
    engagementId: input.engagementId,
    sensor: input.sensor,
    status: input.status,
    message: input.message,
    findingCount: input.findingCount,
    startedAt: nowIso(),
    finishedAt: nowIso(),
    artifactPath: input.artifactPath,
  });
}

export async function collectNuclei(input: {
  engagementId: string;
  targets: string[];
  tags?: string[];
}): Promise<{ findings: Finding[]; artifactPath: string; command: string }> {
  const engagement = requireEngagement(input.engagementId);
  assertEngagementRunnable(engagement);
  const artifactDir = sensorArtifactDir(engagement.id, "nuclei");
  try {
    const result = await runNuclei({
      engagement,
      targets: input.targets,
      artifactDir,
      tags: input.tags,
    });
    persistFindings(engagement, result.findings);
    recordRun({
      engagementId: engagement.id,
      sensor: "nuclei",
      status: "succeeded",
      message: result.command,
      findingCount: result.findings.length,
      artifactPath: result.artifactPath,
    });
    return result;
  } catch (error) {
    recordRun({
      engagementId: engagement.id,
      sensor: "nuclei",
      status: error instanceof Error && error.name === "ScopeError" ? "blocked" : "failed",
      message: error instanceof Error ? error.message : String(error),
      findingCount: 0,
      artifactPath: null,
    });
    throw error;
  }
}

export function loadNucleiFixture(engagementId: string, fixturePath?: string): Finding[] {
  const engagement = requireEngagement(engagementId);
  assertEngagementRunnable(engagement);
  const file = fixturePath ?? path.join(resolveRepoRoot(), "lab/fixtures/nuclei/juiceshop.jsonl");
  const artifactDir = sensorArtifactDir(engagement.id, "nuclei");
  const dest = path.join(artifactDir, "fixture.jsonl");
  fs.copyFileSync(file, dest);
  const findings = parseNucleiJsonl(fs.readFileSync(dest, "utf8"), engagement.id, dest).filter(
    (finding) => {
      try {
        assertTargetInScope(finding.asset, engagement.scope);
        return true;
      } catch {
        return false;
      }
    },
  );
  persistFindings(engagement, findings);
  recordRun({
    engagementId: engagement.id,
    sensor: "nuclei",
    status: "succeeded",
    message: `Loaded Nuclei fixture from ${file}`,
    findingCount: findings.length,
    artifactPath: dest,
  });
  return findings;
}

export async function collectOnion(input: {
  engagementId: string;
  query?: string;
}): Promise<{ findings: Finding[]; mode: string }> {
  const engagement = requireEngagement(input.engagementId);
  assertEngagementRunnable(engagement);
  const artifactPath = path.join(sensorArtifactDir(engagement.id, "security_onion"), `events-${Date.now()}.json`);
  try {
    const result = await collectSecurityOnion({
      engagement,
      query: input.query,
      artifactPath,
    });
    persistFindings(engagement, result.findings);
    recordRun({
      engagementId: engagement.id,
      sensor: "security_onion",
      status: "succeeded",
      message: `${result.mode} query`,
      findingCount: result.findings.length,
      artifactPath: result.artifactPath,
    });
    return { findings: result.findings, mode: result.mode };
  } catch (error) {
    recordRun({
      engagementId: engagement.id,
      sensor: "security_onion",
      status: "failed",
      message: error instanceof Error ? error.message : String(error),
      findingCount: 0,
      artifactPath: null,
    });
    throw error;
  }
}

export function ingestOpenAntReport(engagementId: string, reportPath: string): Finding[] {
  const engagement = requireEngagement(engagementId);
  const result = ingestOpenAnt({ engagement, reportPath });
  persistFindings(engagement, result.findings);
  recordRun({
    engagementId: engagement.id,
    sensor: "openant",
    status: "succeeded",
    message: `Ingested ${reportPath}`,
    findingCount: result.findings.length,
    artifactPath: result.artifactPath,
  });
  return result.findings;
}

/**
 * Generic ingest for any registered report sensor (SCuBA, Purple Knight, Forest
 * Druid, Prowler, vuln scanners, SCAP, Trivy, SCA, IaC, secrets, ScubaGoggles,
 * BloodHound, ...). Scope enforcement, file reading, persistence, and run
 * recording are handled here so a new sensor is just a registry descriptor.
 */
export function ingestReport(engagementId: string, sensorId: string, reportPath: string): Finding[] {
  const engagement = requireEngagement(engagementId);
  const sensor = getReportSensor(sensorId);
  if (!sensor) {
    throw new Error(`Unknown report sensor: ${sensorId}`);
  }
  assertRepoScope(engagement);
  const artifactPath = assertRepoInScope(reportPath, engagement.scope);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`${sensor.label} report not found: ${artifactPath}`);
  }
  const raw = fs.readFileSync(artifactPath, "utf8");
  const result = sensor.parse(raw, {
    engagementId: engagement.id,
    artifactPath,
    scope: engagement.scope,
  });
  persistFindings(engagement, result.findings);
  recordRun({
    engagementId: engagement.id,
    sensor: sensor.id,
    status: "succeeded",
    message: sensor.summaryMessage(result.summary),
    findingCount: result.findings.length,
    artifactPath,
  });
  return result.findings;
}

export function ingestExternalPayload(input: {
  engagementId: string;
  filePath?: string;
  payload?: unknown;
}): Finding[] {
  const engagement = requireEngagement(input.engagementId);
  const artifactPath = path.join(
    sensorArtifactDir(engagement.id, "external"),
    `ingest-${Date.now()}.json`,
  );
  const result = ingestExternal({
    engagement,
    filePath: input.filePath,
    payload: input.payload,
    artifactPath,
  });
  persistFindings(engagement, result.findings);
  recordRun({
    engagementId: engagement.id,
    sensor: "external",
    status: "succeeded",
    message: `Ingested ${result.tool}`,
    findingCount: result.findings.length,
    artifactPath: result.artifactPath,
  });
  return result.findings;
}

export function generatePlan(engagementId: string): GrcPlan {
  const engagement = requireEngagement(engagementId);
  const findings = applyMappings(listFindings(engagementId));
  replaceFindingMappings(findings);
  const plan = buildGrcPlan(engagementId, findings);
  savePlan(plan);
  saveEngagement({
    ...engagement,
    status: findings.length ? "ready" : engagement.status,
    updatedAt: nowIso(),
  });
  return plan;
}

export async function exportEngagement(engagementId: string, dryRun = true) {
  const engagement = requireEngagement(engagementId);
  const plan = latestPlan(engagementId) ?? generatePlan(engagementId);
  const result = await exportToRiskReady({ engagement, plan, dryRun });
  const exportId = newId("exp");
  const dest = path.join(sensorArtifactDir(engagement.id, "export"), `${exportId}.json`);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, JSON.stringify(result.bundle, null, 2));
  saveExportRun({
    id: exportId,
    engagementId,
    planId: plan.id,
    dryRun,
    status: dryRun ? "dry-run" : result.posted ? "posted" : "post-failed",
    bundle: result.bundle,
    response: result.results,
  });
  if (!dryRun) {
    saveEngagement({ ...engagement, status: "exported", updatedAt: nowIso() });
  }
  return { ...result, exportId, artifactPath: dest };
}

export function sensorHealth() {
  return allSensorHealth();
}

/** Engagement-scoped CIS v8.1 coverage computed from the findings actually ingested. */
export function cisCoverageForEngagement(engagementId: string) {
  return cisCoverageForFindings(listFindings(engagementId));
}

const SEVERITY_WEIGHT: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

/**
 * A client-facing assessment report for an engagement: executive posture,
 * findings breakdown, CIS v8.1 coverage, top risks, POA&M, and a prioritized
 * remediation roadmap. Read-only (does not mutate engagement state).
 */
export function assessmentReport(engagementId: string) {
  const engagement = requireEngagement(engagementId);
  const findings = applyMappings(listFindings(engagementId));
  // Build the plan from the CURRENT findings so every section of the report
  // (posture, controls, risks, POA&M, findings breakdown) shares one snapshot
  // with the coverage view. A stale saved plan would make these disagree.
  const plan = buildGrcPlan(engagementId, findings);
  const posture = computePosture(plan);
  const coverage = cisCoverageForFindings(findings);
  const bundle = buildExportBundle(engagement, plan, { dryRun: true });

  const risks = [...plan.risks].sort((a, b) => b.inherentScore - a.inherentScore);
  const roadmap = [...(bundle.poamItems as Array<Record<string, unknown>>)].sort((a, b) => {
    const sev = (SEVERITY_WEIGHT[String(b.severity)] ?? 0) - (SEVERITY_WEIGHT[String(a.severity)] ?? 0);
    return sev !== 0 ? sev : String(a.scheduledCompletionDate).localeCompare(String(b.scheduledCompletionDate));
  });

  return {
    generatedAt: nowIso(),
    engagement: {
      id: engagement.id,
      clientName: engagement.clientName,
      title: engagement.title,
      status: engagement.status,
      authorizedBy: engagement.authorization.authorizedBy,
      scope: engagement.scope,
    },
    posture,
    findings: {
      total: plan.summary.findingCount,
      bySeverity: plan.summary.bySeverity,
      bySource: plan.summary.bySource,
    },
    controls: {
      total: plan.summary.controlCount,
      gaps: plan.controls.filter((c) => c.status === "gap").length,
      partial: plan.controls.filter((c) => c.status === "partial").length,
      evidenceOnly: plan.controls.filter((c) => c.status === "evidence-only").length,
      items: plan.controls,
    },
    coverage,
    risks,
    nonconformities: plan.nonconformities,
    poamItems: bundle.poamItems,
    roadmap,
    narrative: plan.narrative,
  };
}

export function engagementOverview(id: string) {
  const engagement = requireEngagement(id);
  const findings = listFindings(id);
  // Posture and the control-gap count reflect the current findings (not a stale
  // saved plan), so the dashboard stays consistent with the report.
  const plan = findings.length ? buildGrcPlan(id, applyMappings(findings)) : null;
  return {
    engagement,
    findings,
    runs: listSensorRuns(id),
    plan,
    posture: plan ? computePosture(plan) : null,
    exports: listExportRuns(id),
    sensors: allSensorHealth(),
  };
}

export { getEngagement, listEngagements, listFindings, latestPlan, listSensorRuns };

export function seedLabEngagement(): Engagement {
  const title = "Juice Shop lab assessment";
  const existing = listEngagements().find((item) => item.title === title);
  if (existing) return existing;
  const root = resolveRepoRoot();
  return createEngagement({
    clientName: "ClearStream Payments Ltd",
    title,
    notes: "Seeded ClearStream lab engagement.",
    authorization: {
      authorizedBy: "A. Consultant",
      authorizedAt: nowIso(),
      roeNotes:
        "Authorized lab only. Scope is local Juice Shop, mock Security Onion, and bundled fixtures. No production scanning.",
      acknowledged: true,
    },
    scope: {
      hosts: [
        "localhost",
        "127.0.0.1",
        "juiceshop.lab",
        "so-manager.lab",
        "workstation.lab",
        "*.lab",
        // Authorized external footprint for the client (OSINT sensors).
        "clearstream.com",
        "*.clearstream.com",
      ],
      cidrs: ["127.0.0.1/32", "203.0.113.0/24"],
      repoPaths: [
        ...new Set([
          path.join(root, "lab/fixtures/openant"),
          path.join(root, "lab/fixtures/external"),
          path.join(root, "lab/fixtures/nuclei"),
          // Every registered report sensor's fixture directory is in scope.
          ...REPORT_SENSORS.map((sensor) => path.join(root, path.dirname(sensor.fixture))),
        ]),
      ],
    },
  });
}
