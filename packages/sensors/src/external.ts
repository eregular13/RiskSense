import fs from "node:fs";
import type { Engagement, Finding, SensorHealth } from "@senseready/schema";
import { assertEngagementRunnable, assertRepoInScope, assertTargetInScope } from "./scope";
import { nucleiRecordToFinding, parseNucleiJsonl } from "./nuclei";
import { asStringArray, newId, normalizeSeverity, nowIso, redact } from "./util";

export function externalHealth(): SensorHealth {
  return {
    id: "external",
    label: "External scanner ingest",
    status: "ready",
    detail:
      "Drop Nuclei JSONL, nmap-style host lists, or { tool, findings[] } JSON. No live pentest runners are attached.",
  };
}

export function ingestExternal(options: {
  engagement: Engagement;
  filePath?: string;
  payload?: unknown;
  artifactPath: string;
}): { findings: Finding[]; artifactPath: string; tool: string } {
  assertEngagementRunnable(options.engagement);

  let rawText: string;
  if (options.filePath) {
    const resolved = assertRepoInScope(options.filePath, options.engagement.scope);
    rawText = fs.readFileSync(resolved, "utf8");
  } else if (options.payload !== undefined) {
    rawText = typeof options.payload === "string" ? options.payload : JSON.stringify(options.payload, null, 2);
  } else {
    throw new Error("Provide a file path or JSON payload to ingest.");
  }

  fs.mkdirSync(options.artifactPath.slice(0, options.artifactPath.lastIndexOf("/")) || ".", {
    recursive: true,
  });
  fs.writeFileSync(options.artifactPath, rawText);

  const { findings, tool } = parseExternal(rawText, options.engagement, options.artifactPath);
  return { findings, artifactPath: options.artifactPath, tool };
}

export function parseExternal(
  rawText: string,
  engagement: Engagement,
  artifactPath: string,
): { findings: Finding[]; tool: string } {
  const trimmed = rawText.trim();
  if (!trimmed) return { findings: [], tool: "unknown" };

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return parseExternalJson(trimmed, engagement, artifactPath);
  }

  const jsonl = parseNucleiJsonl(trimmed, engagement.id, artifactPath).filter((finding) =>
    inNetworkScope(finding.asset, engagement),
  );
  if (jsonl.length) return { findings: jsonl, tool: "nuclei" };

  return { findings: [], tool: "unknown" };
}

function parseExternalJson(
  raw: string,
  engagement: Engagement,
  artifactPath: string,
): { findings: Finding[]; tool: string } {
  const parsed = JSON.parse(raw) as unknown;

  if (Array.isArray(parsed)) {
    const findings = parsed.flatMap((item) => recordToFindings(item, engagement, artifactPath, "external"));
    return { findings, tool: "external" };
  }

  if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    const tool = String(obj.tool ?? obj.scanner ?? "external");
    if (Array.isArray(obj.findings)) {
      const findings = obj.findings.flatMap((item) =>
        recordToFindings(item, engagement, artifactPath, tool),
      );
      return { findings, tool };
    }
    if (Array.isArray(obj.results)) {
      const findings = obj.results.flatMap((item) =>
        recordToFindings(item, engagement, artifactPath, tool),
      );
      return { findings, tool };
    }
    if (Array.isArray(obj.hosts)) {
      return { findings: nmapHostsToFindings(obj.hosts, engagement, artifactPath, tool), tool };
    }
  }

  return { findings: [], tool: "external" };
}

function nmapHostsToFindings(
  hosts: unknown[],
  engagement: Engagement,
  artifactPath: string,
  tool: string,
): Finding[] {
  const findings: Finding[] = [];
  for (const host of hosts) {
    if (!host || typeof host !== "object") continue;
    const record = host as Record<string, unknown>;
    const address = String(record.address ?? record.ip ?? record.host ?? "");
    if (!address || !inNetworkScope(address, engagement)) continue;
    const ports = Array.isArray(record.ports) ? record.ports : [];
    const open = ports
      .map((port) => (port && typeof port === "object" ? (port as Record<string, unknown>) : null))
      .filter((port): port is Record<string, unknown> => Boolean(port && port.state === "open"));
    findings.push({
      id: newId("fnd"),
      engagementId: engagement.id,
      source: "external",
      severity: open.length ? "info" : "info",
      title: `Host inventory: ${address}`,
      description:
        open.length > 0
          ? `Open services reported by ${tool}: ${open
              .map((port) => `${port.port}/${port.protocol ?? "tcp"} ${port.service ?? ""}`)
              .join(", ")}`
          : `Host ${address} reported with no open services.`,
      asset: address,
      cwe: [],
      cve: [],
      tags: ["inventory", tool],
      evidenceRef: artifactPath,
      observedAt: nowIso(),
      raw: redact(record),
      mappedControls: [],
      createdAt: nowIso(),
    });
  }
  return findings;
}

function recordToFindings(
  item: unknown,
  engagement: Engagement,
  artifactPath: string,
  tool: string,
): Finding[] {
  if (!item || typeof item !== "object") return [];
  const record = item as Record<string, unknown>;
  if (record.template || record.template_id || record["template-id"] || record.info) {
    const finding = nucleiRecordToFinding(record, engagement.id, artifactPath);
    finding.source = "external";
    finding.tags = [...finding.tags, tool];
    return inNetworkScope(finding.asset, engagement) ? [finding] : [];
  }

  const asset = String(record.asset ?? record.host ?? record.target ?? record.url ?? record.file ?? "unknown");
  const looksLikeHost = /:\/\//.test(asset) || asset.includes(".") || /^\d+\.\d+\.\d+\.\d+$/.test(asset);
  if (looksLikeHost && !inNetworkScope(asset, engagement)) return [];

  return [
    {
      id: newId("fnd"),
      engagementId: engagement.id,
      source: "external",
      severity: normalizeSeverity(record.severity),
      title: String(record.title ?? record.name ?? `${tool} finding`),
      description: String(record.description ?? record.summary ?? `Finding imported from ${tool}.`),
      asset,
      cwe: asStringArray(record.cwe).map((value) =>
        value.toUpperCase().startsWith("CWE-") ? value.toUpperCase() : value,
      ),
      cve: asStringArray(record.cve).map((value) => value.toUpperCase()),
      tags: asStringArray(record.tags).concat([tool]),
      evidenceRef: artifactPath,
      observedAt: String(record.observedAt ?? nowIso()),
      raw: redact(record),
      mappedControls: [],
      createdAt: nowIso(),
    },
  ];
}

function inNetworkScope(asset: string, engagement: Engagement): boolean {
  try {
    assertTargetInScope(asset, engagement.scope);
    return true;
  } catch {
    return false;
  }
}
