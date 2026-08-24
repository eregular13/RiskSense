import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { applyMappings, buildGrcPlan } from "@senseready/controls";
import { exportPlan as exportToRiskReady } from "@senseready/riskready";
import type { CreateEngagement, Engagement, Finding, GrcPlan, Scope } from "@senseready/schema";
import {
  allSensorHealth,
  assertEngagementRunnable,
  assertTargetInScope,
  collectSecurityOnion,
  ingestExternal,
  ingestForestDruid,
  ingestOpenAnt,
  ingestPurpleKnight,
  ingestScuba,
  parseNucleiJsonl,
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

export function ingestScubaReport(engagementId: string, reportPath: string): Finding[] {
  const engagement = requireEngagement(engagementId);
  const result = ingestScuba({ engagement, reportPath });
  persistFindings(engagement, result.findings);
  const { failures, warnings, passes, policies, tenant } = result.summary;
  recordRun({
    engagementId: engagement.id,
    sensor: "scuba",
    status: "succeeded",
    message: `SCuBA ${tenant}: ${failures} fail, ${warnings} warn, ${passes} pass across ${policies} policies`,
    findingCount: result.findings.length,
    artifactPath: result.artifactPath,
  });
  return result.findings;
}

export function ingestPurpleKnightReport(engagementId: string, reportPath: string): Finding[] {
  const engagement = requireEngagement(engagementId);
  const result = ingestPurpleKnight({ engagement, reportPath });
  persistFindings(engagement, result.findings);
  const { failed, passed, indicators, iocs, forest } = result.summary;
  recordRun({
    engagementId: engagement.id,
    sensor: "purple_knight",
    status: "succeeded",
    message: `Purple Knight ${forest}: ${failed} failed (${iocs} IOC), ${passed} passed across ${indicators} indicators`,
    findingCount: result.findings.length,
    artifactPath: result.artifactPath,
  });
  return result.findings;
}

export function ingestForestDruidReport(engagementId: string, reportPath: string): Finding[] {
  const engagement = requireEngagement(engagementId);
  const result = ingestForestDruid({ engagement, reportPath });
  persistFindings(engagement, result.findings);
  const { risky, approved, paths, forest } = result.summary;
  recordRun({
    engagementId: engagement.id,
    sensor: "forest_druid",
    status: "succeeded",
    message: `Forest Druid ${forest}: ${risky} risky Tier 0 path(s), ${approved} approved across ${paths} relationships`,
    findingCount: result.findings.length,
    artifactPath: result.artifactPath,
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

export function engagementOverview(id: string) {
  const engagement = requireEngagement(id);
  return {
    engagement,
    findings: listFindings(id),
    runs: listSensorRuns(id),
    plan: latestPlan(id),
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
      ],
      cidrs: ["127.0.0.1/32"],
      repoPaths: [
        path.join(root, "lab/fixtures/openant"),
        path.join(root, "lab/fixtures/external"),
        path.join(root, "lab/fixtures/nuclei"),
        path.join(root, "lab/fixtures/scuba"),
        path.join(root, "lab/fixtures/purple-knight"),
        path.join(root, "lab/fixtures/forest-druid"),
      ],
    },
  });
}
