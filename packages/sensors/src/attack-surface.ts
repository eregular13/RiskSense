import type { MappedControl, Severity } from "@senseready/schema";
import { ASSET_INVENTORY, NETWORK_SECURITY } from "./common-controls";
import { buildFinding, parseRecords, statusIn, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

// Internet-facing services/panels that are notable exposures when discovered
// externally. Word-boundary matched so tokens like "rdp" don't match inside
// "WordPress".
const RISKY_EXPOSURE =
  /\b(admin|login|signin|jenkins|gitlab|phpmyadmin|adminer|staging|uat|vpn|rdp|citrix|owa|webmail|jira|confluence|grafana|kibana|portainer|dashboard|sonar|nexus|artifactory|dev|test)\b/i;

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
    hosts += 1;

    const ip = get("ip", "ip address", "a", "address");
    const tech = get("tech", "technologies", "webserver", "cpe");
    const title = get("title", "page title");
    const context = `${host} ${tech} ${title}`;
    const risky = RISKY_EXPOSURE.test(context);
    if (risky) exposed += 1;

    findings.push(
      buildFinding({
        ctx,
        source: "attack_surface",
        severity: risky ? "high" : ("medium" as Severity),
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
