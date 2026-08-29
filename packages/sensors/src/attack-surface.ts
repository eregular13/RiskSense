import type { MappedControl, Severity } from "@senseready/schema";
import { ASSET_INVENTORY, NETWORK_SECURITY } from "./common-controls";
import { buildFinding, hostInScope, parseRecords, statusIn, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

// Sensitive management panels/services — matched (word-boundary) across host,
// tech, and title. Bare "dev"/"test" are NOT here (they false-positive on
// titles like "Speed test results").
const PANEL_EXPOSURE =
  /\b(admin|login|signin|jenkins|gitlab|phpmyadmin|adminer|vpn|rdp|citrix|owa|webmail|jira|confluence|grafana|kibana|portainer|sonar|nexus|artifactory|gitea|rundeck|prometheus|consul)\b/i;
// Non-production/host-label surfaces — matched against the hostname only, as
// dotted/hyphenated labels ("dev.", "-staging", "test-", "uat.").
const HOST_LABEL_EXPOSURE = /(^|[.-])(dev|devops|stag|staging|test|testing|uat|preprod|qa|sandbox)([.-]|$)/i;

/**
 * External asset discovery (passive OSINT): ingest a subdomain/attack-surface
 * export (subfinder, amass, httpx, assetfinder). Live external hosts become
 * enterprise-asset-inventory items to confirm/authorize; risky exposed panels
 * (admin/login/dev/VPN, etc.) additionally map to network-exposure control gaps.
 * Passive only — public sources about the engagement's authorized domains.
 */
export function parseAttackSurface(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["hosts", "subdomains", "results", "assets", "items"],
    headerHints: ["host", "subdomain", "ip", "status", "tech"],
  });

  let hosts = 0;
  let exposed = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const host = get("host", "subdomain", "name", "fqdn", "url", "domain");
    if (!host) continue;
    recognized += 1;

    const statusRaw = get("status", "state", "alive", "http_status", "status_code");
    if (statusIn(statusRaw, ["down", "dead", "offline", "no", "false", "nxdomain"]) || statusRaw === "0") continue;
    // Only assess hosts within the engagement's authorized domain/IP scope.
    if (!hostInScope(host, ctx)) continue;
    hosts += 1;

    const ip = get("ip", "ip address", "a", "address");
    const tech = get("tech", "technologies", "webserver", "cpe");
    const title = get("title", "page title");
    const risky = PANEL_EXPOSURE.test(`${host} ${tech} ${title}`) || HOST_LABEL_EXPOSURE.test(host);
    if (risky) exposed += 1;

    findings.push(
      buildFinding({
        ctx,
        source: "attack_surface",
        // A discovered but non-risky known asset is evidence (info) for the
        // inventory control, not a gap; risky exposures are high.
        severity: (risky ? "high" : "info") as Severity,
        title: risky ? `Exposed external service: ${host}` : `External asset discovered: ${host}`,
        description: risky
          ? `Internet-facing service "${title || tech || host}" is publicly reachable at ${host}${ip ? ` (${ip})` : ""}. Confirm it is authorized, hardened, and access-restricted.`
          : `Externally discoverable host ${host}${ip ? ` (${ip})` : ""}${tech ? `, running ${tech}` : ""}. Confirm it is a known, managed enterprise asset (shadow-IT check).`,
        asset: host,
        tags: ["attack-surface", "osint", "external", risky ? "exposed-panel" : "asset"].filter(Boolean),
        mappedControls: [risky ? NETWORK_SECURITY : ASSET_INVENTORY] as MappedControl[],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized attack-surface export: expected a 'Host'/'Subdomain' column.");
  }

  return { findings, summary: { hosts, exposed } };
}

export const attackSurfaceSensor: ReportSensor = {
  id: "attack_surface",
  label: "External attack surface (OSINT)",
  detail:
    "Ingest-only. Import a passive external-asset-discovery export (subfinder, amass, httpx, assetfinder — CSV or JSON) for the engagement's authorized domains. Live hosts become asset-inventory items; risky exposed panels become network-exposure gaps. SenseReady does not actively scan.",
  fixture: "lab/fixtures/attack-surface/attack-surface.csv",
  parse: parseAttackSurface,
  summaryMessage: (s) => `Attack surface: ${s.hosts} external hosts (${s.exposed} risky exposures)`,
  cisControls: ["1", "12"],
};
