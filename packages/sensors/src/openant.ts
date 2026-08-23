import fs from "node:fs";
import path from "node:path";
import type { Engagement, Finding, SensorHealth } from "@senseready/schema";
import { assertRepoInScope, assertRepoScope } from "./scope";
import { asStringArray, newId, normalizeSeverity, nowIso, redact } from "./util";

export function openAntHealth(): SensorHealth {
  return {
    id: "openant",
    label: "OpenAnt",
    status: "ready",
    detail:
      "Ingest-only. Import OpenAnt report JSON or markdown. SenseReady will not run verify or dynamic-test stages.",
  };
}

export function ingestOpenAnt(options: {
  engagement: Engagement;
  reportPath: string;
}): { findings: Finding[]; artifactPath: string } {
  assertRepoScope(options.engagement);
  const artifactPath = assertRepoInScope(options.reportPath, options.engagement.scope);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`OpenAnt report not found: ${artifactPath}`);
  }

  const raw = fs.readFileSync(artifactPath, "utf8");
  const findings =
    artifactPath.endsWith(".json") || artifactPath.endsWith(".jsonl")
      ? parseOpenAntJson(raw, options.engagement.id, artifactPath)
      : parseOpenAntMarkdown(raw, options.engagement.id, artifactPath);

  return { findings, artifactPath };
}

export function parseOpenAntJson(raw: string, engagementId: string, artifactPath: string): Finding[] {
  const parsed = JSON.parse(raw) as unknown;
  const records = extractRecords(parsed);
  return records.map((record) => recordToFinding(record, engagementId, artifactPath));
}

function extractRecords(parsed: unknown): Record<string, unknown>[] {
  if (Array.isArray(parsed)) {
    return parsed.filter((item) => item && typeof item === "object") as Record<string, unknown>[];
  }
  if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    for (const key of ["findings", "vulnerabilities", "results", "disclosures"]) {
      if (Array.isArray(obj[key])) {
        return obj[key] as Record<string, unknown>[];
      }
    }
    if (obj.title || obj.cwe || obj.severity) return [obj];
  }
  return [];
}

function recordToFinding(
  record: Record<string, unknown>,
  engagementId: string,
  artifactPath: string,
): Finding {
  const file = String(record.file ?? record.path ?? record.location ?? record.asset ?? "repository");
  return {
    id: newId("fnd"),
    engagementId,
    source: "openant",
    severity: normalizeSeverity(record.severity ?? record.risk),
    title: String(record.title ?? record.name ?? record.rule ?? "OpenAnt finding"),
    description: String(
      record.description ?? record.summary ?? record.details ?? "Verified code-level weakness from an OpenAnt report.",
    ),
    asset: file,
    cwe: asStringArray(record.cwe ?? record.cwes).map(normalizeCwe),
    cve: asStringArray(record.cve ?? record.cves).map((item) => item.toUpperCase()),
    tags: asStringArray(record.tags).concat(["openant", "sast"]),
    evidenceRef: artifactPath,
    observedAt: String(record.observedAt ?? record.timestamp ?? nowIso()),
    raw: redact(record),
    mappedControls: [],
    createdAt: nowIso(),
  };
}

function normalizeCwe(value: string): string {
  const upper = value.toUpperCase();
  if (upper.startsWith("CWE-")) return upper;
  if (/^\d+$/.test(upper)) return `CWE-${upper}`;
  return upper;
}

export function parseOpenAntMarkdown(raw: string, engagementId: string, artifactPath: string): Finding[] {
  const chunks = raw.split(/^## /m).filter((chunk) => /cwe|severity|vulnerability/i.test(chunk));
  if (!chunks.length) {
    return [
      {
        id: newId("fnd"),
        engagementId,
        source: "openant",
        severity: "info",
        title: path.basename(artifactPath),
        description: raw.slice(0, 800) || "OpenAnt markdown report ingested.",
        asset: artifactPath,
        cwe: [],
        cve: [],
        tags: ["openant"],
        evidenceRef: artifactPath,
        observedAt: nowIso(),
        raw: { markdown: raw.slice(0, 4000) },
        mappedControls: [],
        createdAt: nowIso(),
      },
    ];
  }

  return chunks.map((chunk) => {
    const title = chunk.split("\n")[0]?.trim() || "OpenAnt finding";
    const cwe = chunk.match(/CWE-\d+/i)?.[0]?.toUpperCase();
    const severityMatch = chunk.match(/severity:\s*([a-z]+)/i)?.[1];
    return {
      id: newId("fnd"),
      engagementId,
      source: "openant" as const,
      severity: normalizeSeverity(severityMatch),
      title,
      description: chunk.slice(0, 1200),
      asset: artifactPath,
      cwe: cwe ? [cwe] : [],
      cve: [],
      tags: ["openant"],
      evidenceRef: artifactPath,
      observedAt: nowIso(),
      raw: { markdown: chunk.slice(0, 4000) },
      mappedControls: [],
      createdAt: nowIso(),
    };
  });
}
