import fs from "node:fs";
import path from "node:path";
import type { Engagement, Finding, SensorHealth } from "@senseready/schema";
import { assertNetworkScope, isHostInScope, parseTargetHost } from "./scope";
import { asStringArray, newId, normalizeSeverity, nowIso, redact } from "./util";

export type SecurityOnionMode = "mock" | "live";

export function securityOnionConfig(): {
  mode: SecurityOnionMode;
  endpoint: string;
  clientId: string;
  clientSecret: string;
  verifyTls: boolean;
} {
  const liveEndpoint = process.env.SO_API_ENDPOINT?.trim();
  const clientId = process.env.SO_CLIENT_ID?.trim() ?? "";
  const clientSecret = process.env.SO_CLIENT_SECRET?.trim() ?? "";
  const mockUrl = process.env.SENSEREADY_SO_MOCK_URL?.trim() || "http://127.0.0.1:18443";
  const forced = process.env.SENSEREADY_SO_MODE?.trim() as SecurityOnionMode | undefined;
  const mode: SecurityOnionMode =
    forced === "live" || forced === "mock"
      ? forced
      : liveEndpoint && clientId && clientSecret
        ? "live"
        : "mock";
  return {
    mode,
    endpoint: (mode === "live" ? liveEndpoint : mockUrl) || mockUrl,
    clientId: mode === "live" ? clientId : process.env.SO_MOCK_CLIENT_ID || "senseready",
    clientSecret: mode === "live" ? clientSecret : process.env.SO_MOCK_CLIENT_SECRET || "lab-secret",
    verifyTls: process.env.SO_API_VERIFY_SSL !== "false",
  };
}

export function securityOnionHealth(): SensorHealth {
  const cfg = securityOnionConfig();
  if (cfg.mode === "mock") {
    return {
      id: "security_onion",
      label: "Security Onion",
      status: "mock",
      detail: `No live grid credentials. Mock Connect API at ${cfg.endpoint}.`,
    };
  }
  return {
    id: "security_onion",
    label: "Security Onion",
    status: "ready",
    detail: `Live Connect API at ${cfg.endpoint}. Read-only event query.`,
  };
}

type SoEvent = {
  id?: string;
  timestamp?: string;
  title?: string;
  severity?: string;
  category?: string;
  source?: { ip?: string };
  destination?: { ip?: string };
  host?: { name?: string };
  rule?: { name?: string; category?: string };
  event?: { module?: string; dataset?: string; severity?: string };
  message?: string;
  tags?: string[];
  observer?: { hostname?: string };
};

export async function collectSecurityOnion(options: {
  engagement: Engagement;
  query?: string;
  artifactPath: string;
}): Promise<{ findings: Finding[]; artifactPath: string; mode: SecurityOnionMode }> {
  assertNetworkScope(options.engagement);
  const cfg = securityOnionConfig();
  const token = await fetchToken(cfg);
  const events = await fetchEvents(cfg, token, options.query ?? "tags:alert OR event.severity:*");
  fs.mkdirSync(path.dirname(options.artifactPath), { recursive: true });
  fs.writeFileSync(options.artifactPath, JSON.stringify({ mode: cfg.mode, events }, null, 2));

  const findings: Finding[] = [];
  for (const event of events) {
    const asset = eventHost(event);
    if (!isHostInScope(parseTargetHost(asset), options.engagement.scope)) {
      continue;
    }
    findings.push(eventToFinding(event, options.engagement.id, options.artifactPath));
  }
  return { findings, artifactPath: options.artifactPath, mode: cfg.mode };
}

function eventHost(event: SoEvent): string {
  return (
    event.host?.name ||
    event.observer?.hostname ||
    event.source?.ip ||
    event.destination?.ip ||
    "unknown"
  );
}

function eventToFinding(event: SoEvent, engagementId: string, artifactPath: string): Finding {
  const category = event.rule?.category || event.category || event.event?.module || "alert";
  const title = event.rule?.name || event.title || event.message || "Security Onion alert";
  return {
    id: newId("fnd"),
    engagementId,
    source: "security_onion",
    severity: normalizeSeverity(event.severity || event.event?.severity),
    title: String(title),
    description: String(event.message || `${category} telemetry from Security Onion.`),
    asset: eventHost(event),
    cwe: [],
    cve: [],
    tags: asStringArray(event.tags).concat([String(category)]),
    evidenceRef: artifactPath,
    observedAt: event.timestamp || nowIso(),
    raw: redact(event),
    mappedControls: [],
    createdAt: nowIso(),
  };
}

async function fetchToken(cfg: ReturnType<typeof securityOnionConfig>): Promise<string> {
  const url = `${cfg.endpoint.replace(/\/$/, "")}/oauth2/token`;
  const basic = Buffer.from(`${cfg.clientId}:${cfg.clientSecret}`).toString("base64");
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Basic ${basic}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: "grant_type=client_credentials",
  });
  if (!response.ok) {
    throw new Error(`Security Onion token request failed (${response.status}).`);
  }
  const body = (await response.json()) as { access_token?: string };
  if (!body.access_token) throw new Error("Security Onion token response missing access_token.");
  return body.access_token;
}

async function fetchEvents(
  cfg: ReturnType<typeof securityOnionConfig>,
  token: string,
  query: string,
): Promise<SoEvent[]> {
  const url = `${cfg.endpoint.replace(/\/$/, "")}/connect/events`;
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ query, range: "24h" }),
  });
  if (!response.ok) {
    throw new Error(`Security Onion event query failed (${response.status}).`);
  }
  const body = (await response.json()) as { events?: SoEvent[] };
  return body.events ?? [];
}
