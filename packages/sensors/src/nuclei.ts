import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Engagement, Finding, SensorHealth } from "@senseready/schema";
import { assertNetworkScope, assertTargetInScope } from "./scope";
import { asStringArray, newId, normalizeSeverity, nowIso, redact } from "./util";

const DEFAULT_TAGS = ["misconfig", "ssl", "exposures", "cves", "http", "tech"];
const ALLOWED_TAGS = new Set([
  "misconfig",
  "ssl",
  "tls",
  "exposures",
  "cves",
  "cve",
  "http",
  "tech",
  "tech-detect",
  "config",
  "headers",
  "exposure",
  "files",
  "fuzz",
  "panel",
  "detect",
]);

export function nucleiBinary(): string | null {
  const configured = process.env.NUCLEI_BIN_PATH;
  if (configured && fs.existsSync(configured)) return configured;
  const fromPath = which("nuclei");
  return fromPath;
}

function which(cmd: string): string | null {
  const pathEnv = process.env.PATH ?? "";
  for (const dir of pathEnv.split(path.delimiter)) {
    const candidate = path.join(dir, cmd);
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export function nucleiHealth(): SensorHealth {
  const bin = nucleiBinary();
  if (!bin) {
    return {
      id: "nuclei",
      label: "Nuclei",
      status: "missing",
      detail:
        "Nuclei is not on PATH. Install ProjectDiscovery Nuclei, or load the lab fixture to continue.",
    };
  }
  return {
    id: "nuclei",
    label: "Nuclei",
    status: "ready",
    detail: `Using ${bin}. Detection templates only; targets must be in engagement scope.`,
  };
}

export function parseNucleiJsonl(text: string, engagementId: string, artifactPath: string): Finding[] {
  const findings: Finding[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }
    findings.push(nucleiRecordToFinding(parsed, engagementId, artifactPath));
  }
  return findings;
}

export function nucleiRecordToFinding(
  record: Record<string, unknown>,
  engagementId: string,
  artifactPath: string,
): Finding {
  const info = (record.info as Record<string, unknown> | undefined) ?? {};
  const classification = (info.classification as Record<string, unknown> | undefined) ?? {};
  const tags = asStringArray(info.tags);
  const cwe = asStringArray(
    classification.cwe_id ?? classification["cwe-id"] ?? classification.cwe ?? info.cwe,
  );
  const cve = asStringArray(classification.cve_id ?? classification.cve ?? record.cve);
  const host = String(record.host ?? record.matched_at ?? record["matched-at"] ?? record.url ?? "unknown");
  const title = String(info.name ?? record.template_id ?? record.template ?? "Nuclei finding");
  const description = String(info.description ?? info.impact ?? "Nuclei detection template matched a scoped host.");

  return {
    id: newId("fnd"),
    engagementId,
    source: "nuclei",
    severity: normalizeSeverity(info.severity ?? record.severity),
    title,
    description,
    asset: host,
    cwe: cwe.map(normalizeCwe),
    cve: cve.map((item) => item.toUpperCase()),
    tags,
    evidenceRef: artifactPath,
    observedAt: String(record.timestamp ?? nowIso()),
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

export async function runNuclei(options: {
  engagement: Engagement;
  targets: string[];
  artifactDir: string;
  tags?: string[];
  severity?: string[];
}): Promise<{ findings: Finding[]; artifactPath: string; command: string }> {
  assertNetworkScope(options.engagement);
  const targets = options.targets.map((target) => {
    assertTargetInScope(target, options.engagement.scope);
    return target;
  });
  if (!targets.length) {
    throw new Error("Provide at least one in-scope target.");
  }

  const bin = nucleiBinary();
  if (!bin) {
    throw new Error("Nuclei is not installed. Load the lab fixture instead, or install nuclei.");
  }

  const tags = (options.tags?.length ? options.tags : DEFAULT_TAGS).filter((tag) =>
    ALLOWED_TAGS.has(tag.toLowerCase()),
  );
  if (!tags.length) {
    throw new Error("No allowed Nuclei template tags remain after the detection allowlist.");
  }

  fs.mkdirSync(options.artifactDir, { recursive: true });
  const artifactPath = path.join(options.artifactDir, `nuclei-${Date.now()}.jsonl`);
  const args = [
    "-jsonl",
    "-silent",
    "-no-color",
    "-tags",
    tags.join(","),
    "-severity",
    (options.severity ?? ["info", "low", "medium", "high", "critical"]).join(","),
    "-o",
    artifactPath,
  ];
  for (const target of targets) {
    args.push("-u", target);
  }

  const command = [bin, ...args].join(" ");
  await execFile(bin, args);
  const text = fs.existsSync(artifactPath) ? fs.readFileSync(artifactPath, "utf8") : "";
  const findings = parseNucleiJsonl(text, options.engagement.id, artifactPath);
  return { findings, artifactPath, command };
}

function execFile(bin: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`Nuclei exited ${code}: ${stderr.slice(0, 800)}`));
    });
  });
}
