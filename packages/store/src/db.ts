import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  Engagement,
  ExportBundle,
  Finding,
  GrcPlan,
  SensorRun,
} from "@senseready/schema";
import { resolveDataDir } from "./paths";

let db: DatabaseSync | null = null;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY,
  client_name TEXT NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  authorization_json TEXT NOT NULL,
  scope_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  source TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  asset TEXT NOT NULL,
  cwe_json TEXT NOT NULL,
  cve_json TEXT NOT NULL,
  tags_json TEXT NOT NULL,
  evidence_ref TEXT,
  observed_at TEXT NOT NULL,
  raw_json TEXT NOT NULL,
  mapped_controls_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);
CREATE TABLE IF NOT EXISTS sensor_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  sensor TEXT NOT NULL,
  status TEXT NOT NULL,
  message TEXT,
  finding_count INTEGER NOT NULL DEFAULT 0,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  artifact_path TEXT
);
CREATE TABLE IF NOT EXISTS grc_plans (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  plan_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS export_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  plan_id TEXT,
  dry_run INTEGER NOT NULL,
  status TEXT NOT NULL,
  bundle_json TEXT NOT NULL,
  response_json TEXT,
  created_at TEXT NOT NULL
);
`;

export function getDb(): DatabaseSync {
  if (db) return db;
  const dir = resolveDataDir();
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, "senseready.sqlite");
  db = new DatabaseSync(file);
  db.exec(SCHEMA);
  return db;
}

export function resetDbConnection(): void {
  if (db) {
    db.close();
    db = null;
  }
}

function rowToEngagement(row: Record<string, unknown>): Engagement {
  return {
    id: String(row.id),
    clientName: String(row.client_name),
    title: String(row.title),
    status: row.status as Engagement["status"],
    notes: String(row.notes ?? ""),
    authorization: JSON.parse(String(row.authorization_json)),
    scope: JSON.parse(String(row.scope_json)),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function rowToFinding(row: Record<string, unknown>): Finding {
  return {
    id: String(row.id),
    engagementId: String(row.engagement_id),
    source: row.source as Finding["source"],
    severity: row.severity as Finding["severity"],
    title: String(row.title),
    description: String(row.description),
    asset: String(row.asset),
    cwe: JSON.parse(String(row.cwe_json)),
    cve: JSON.parse(String(row.cve_json)),
    tags: JSON.parse(String(row.tags_json)),
    evidenceRef: row.evidence_ref ? String(row.evidence_ref) : null,
    observedAt: String(row.observed_at),
    raw: JSON.parse(String(row.raw_json)),
    mappedControls: JSON.parse(String(row.mapped_controls_json)),
    createdAt: String(row.created_at),
  };
}

function rowToRun(row: Record<string, unknown>): SensorRun {
  return {
    id: String(row.id),
    engagementId: String(row.engagement_id),
    sensor: String(row.sensor),
    status: row.status as SensorRun["status"],
    message: row.message ? String(row.message) : null,
    findingCount: Number(row.finding_count),
    startedAt: String(row.started_at),
    finishedAt: row.finished_at ? String(row.finished_at) : null,
    artifactPath: row.artifact_path ? String(row.artifact_path) : null,
  };
}

export function listEngagements(): Engagement[] {
  const rows = getDb()
    .prepare("SELECT * FROM engagements ORDER BY updated_at DESC")
    .all() as Record<string, unknown>[];
  return rows.map(rowToEngagement);
}

export function getEngagement(id: string): Engagement | null {
  const row = getDb().prepare("SELECT * FROM engagements WHERE id = ?").get(id) as
    | Record<string, unknown>
    | undefined;
  return row ? rowToEngagement(row) : null;
}

export function requireEngagement(id: string): Engagement {
  const engagement = getEngagement(id);
  if (!engagement) throw new Error(`Engagement ${id} not found.`);
  return engagement;
}

export function saveEngagement(engagement: Engagement): Engagement {
  getDb()
    .prepare(
      `INSERT INTO engagements (
        id, client_name, title, status, notes, authorization_json, scope_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        client_name = excluded.client_name,
        title = excluded.title,
        status = excluded.status,
        notes = excluded.notes,
        authorization_json = excluded.authorization_json,
        scope_json = excluded.scope_json,
        updated_at = excluded.updated_at`,
    )
    .run(
      engagement.id,
      engagement.clientName,
      engagement.title,
      engagement.status,
      engagement.notes,
      JSON.stringify(engagement.authorization),
      JSON.stringify(engagement.scope),
      engagement.createdAt,
      engagement.updatedAt,
    );
  return engagement;
}

export function insertFindings(findings: Finding[]): void {
  const stmt = getDb().prepare(
    `INSERT INTO findings (
      id, engagement_id, source, severity, title, description, asset, cwe_json, cve_json,
      tags_json, evidence_ref, observed_at, raw_json, mapped_controls_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      severity = excluded.severity,
      title = excluded.title,
      description = excluded.description,
      asset = excluded.asset,
      cwe_json = excluded.cwe_json,
      cve_json = excluded.cve_json,
      tags_json = excluded.tags_json,
      evidence_ref = excluded.evidence_ref,
      observed_at = excluded.observed_at,
      raw_json = excluded.raw_json,
      mapped_controls_json = excluded.mapped_controls_json`,
  );
  const database = getDb();
  database.exec("BEGIN");
  try {
    for (const finding of findings) {
      stmt.run(
        finding.id,
        finding.engagementId,
        finding.source,
        finding.severity,
        finding.title,
        finding.description,
        finding.asset,
        JSON.stringify(finding.cwe),
        JSON.stringify(finding.cve),
        JSON.stringify(finding.tags),
        finding.evidenceRef,
        finding.observedAt,
        JSON.stringify(finding.raw ?? {}),
        JSON.stringify(finding.mappedControls),
        finding.createdAt,
      );
    }
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
}

export function listFindings(engagementId: string): Finding[] {
  const rows = getDb()
    .prepare("SELECT * FROM findings WHERE engagement_id = ? ORDER BY created_at DESC")
    .all(engagementId) as Record<string, unknown>[];
  return rows.map(rowToFinding);
}

export function replaceFindingMappings(findings: Finding[]): void {
  const database = getDb();
  const stmt = database.prepare("UPDATE findings SET mapped_controls_json = ? WHERE id = ?");
  database.exec("BEGIN");
  try {
    for (const finding of findings) {
      stmt.run(JSON.stringify(finding.mappedControls), finding.id);
    }
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
}

export function saveSensorRun(run: SensorRun): void {
  getDb()
    .prepare(
      `INSERT INTO sensor_runs (
        id, engagement_id, sensor, status, message, finding_count, started_at, finished_at, artifact_path
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      run.id,
      run.engagementId,
      run.sensor,
      run.status,
      run.message,
      run.findingCount,
      run.startedAt,
      run.finishedAt,
      run.artifactPath,
    );
}

export function listSensorRuns(engagementId: string): SensorRun[] {
  const rows = getDb()
    .prepare("SELECT * FROM sensor_runs WHERE engagement_id = ? ORDER BY started_at DESC")
    .all(engagementId) as Record<string, unknown>[];
  return rows.map(rowToRun);
}

export function savePlan(plan: GrcPlan): GrcPlan {
  getDb()
    .prepare("INSERT INTO grc_plans (id, engagement_id, plan_json, created_at) VALUES (?, ?, ?, ?)")
    .run(plan.id, plan.engagementId, JSON.stringify(plan), plan.createdAt);
  return plan;
}

export function latestPlan(engagementId: string): GrcPlan | null {
  const row = getDb()
    .prepare("SELECT plan_json FROM grc_plans WHERE engagement_id = ? ORDER BY created_at DESC LIMIT 1")
    .get(engagementId) as { plan_json: string } | undefined;
  return row ? (JSON.parse(row.plan_json) as GrcPlan) : null;
}

export function saveExportRun(input: {
  id: string;
  engagementId: string;
  planId: string | null;
  dryRun: boolean;
  status: string;
  bundle: ExportBundle;
  response: unknown;
}): void {
  getDb()
    .prepare(
      `INSERT INTO export_runs (
        id, engagement_id, plan_id, dry_run, status, bundle_json, response_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      input.id,
      input.engagementId,
      input.planId,
      input.dryRun ? 1 : 0,
      input.status,
      JSON.stringify(input.bundle),
      JSON.stringify(input.response ?? null),
      new Date().toISOString(),
    );
}

export function listExportRuns(engagementId: string): Array<{
  id: string;
  dryRun: boolean;
  status: string;
  createdAt: string;
  bundle: ExportBundle;
}> {
  const rows = getDb()
    .prepare(
      "SELECT id, dry_run, status, created_at, bundle_json FROM export_runs WHERE engagement_id = ? ORDER BY created_at DESC",
    )
    .all(engagementId) as Record<string, unknown>[];
  return rows.map((row) => ({
    id: String(row.id),
    dryRun: Boolean(row.dry_run),
    status: String(row.status),
    createdAt: String(row.created_at),
    bundle: JSON.parse(String(row.bundle_json)) as ExportBundle,
  }));
}
