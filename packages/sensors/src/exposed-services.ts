import { NETWORK_SECURITY, VULN_MGMT } from "./common-controls";
import { buildFinding, parseRecords, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

const RISKY_PORTS = new Set([
  21, 23, 25, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 9300, 11211, 27017,
]);
const RISKY_PRODUCT =
  /(rdp|remote desktop|smb|netbios|telnet|vnc|ftp|elasticsearch|kibana|redis|mongodb|mysql|postgres|mssql|sql server|memcached|docker|couchdb|rsync|ldap)/i;

/**
 * Exposed-service discovery (passive OSINT): ingest a Shodan/Censys export of
 * internet-facing services for the engagement's authorized hosts/org. Exposed
 * risky services map to network-exposure gaps; services carrying known CVEs map
 * to vulnerability management. Passive — no scanning is performed here.
 */
export function parseExposedServices(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["matches", "data", "results", "services", "hosts"],
    headerHints: ["ip", "ip_str", "port", "product", "service", "hostnames"],
  });

  let services = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const ip = get("ip", "ip_str", "address");
    const host = get("hostnames", "hostname", "domain") || ip;
    if (!ip && !host) continue;
    recognized += 1;
    services += 1;

    const port = Number(get("port", "port_number").replace(/[^0-9]/g, ""));
    const product = get("product", "service", "service_name", "banner", "transport");
    const cves = collectCves(row, get);
    const riskyService = (Number.isFinite(port) && RISKY_PORTS.has(port)) || RISKY_PRODUCT.test(product);
    const web = [80, 443, 8080, 8443].includes(port);

    if (cves.length) {
      findings.push(
        buildFinding({
          ctx,
          source: "exposed_services",
          severity: "high",
          title: `Exposed service with known CVE: ${product || "service"} on ${host}:${port || "?"}`,
          description: `Internet-facing ${product || "service"} on ${host}${ip ? ` (${ip})` : ""} port ${port || "?"} is affected by ${cves.join(", ")}.`,
          asset: `${host}:${port || "?"}`,
          cve: cves,
          tags: ["exposed-services", "osint", "external", "cve"],
          mappedControls: [VULN_MGMT],
          raw: row,
        }),
      );
      continue;
    }

    findings.push(
      buildFinding({
        ctx,
        source: "exposed_services",
        severity: riskyService ? "high" : web ? "low" : "medium",
        title: `Exposed service: ${product || "service"} on ${host}:${port || "?"}`,
        description: `${product || "A service"} is exposed to the internet on ${host}${ip ? ` (${ip})` : ""} port ${port || "?"}. ${
          riskyService
            ? "This is a high-risk service that should not be internet-facing; restrict access to a VPN/allowlist."
            : "Confirm the exposure is required and access-restricted."
        }`,
        asset: `${host}:${port || "?"}`,
        tags: ["exposed-services", "osint", "external", get("org", "organization").toLowerCase()].filter(Boolean),
        mappedControls: [NETWORK_SECURITY],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized exposed-services export: expected an 'ip'/'ip_str' or 'hostnames' field.");
  }

  return { findings, summary: { services } };
}

function collectCves(row: Record<string, string>, get: (...keys: string[]) => string): string[] {
  const cves = new Set<string>();
  const field = get("vulns", "cve", "cves", "vulnerabilities");
  for (const token of field.split(/[,\s]+/)) {
    if (/^cve-\d+-\d+$/i.test(token)) cves.add(token.toUpperCase());
  }
  // Flattened Shodan JSON exposes vulns as `vulns.CVE-2021-23017.*` keys.
  for (const key of Object.keys(row)) {
    const match = key.match(/cve-\d{4}-\d+/i);
    if (match) cves.add(match[0].toUpperCase());
  }
  return [...cves];
}

export const exposedServicesSensor: ReportSensor = {
  id: "exposed_services",
  label: "Exposed services (Shodan/Censys)",
  detail:
    "Ingest-only. Import a Shodan/Censys export of internet-facing services for the engagement's authorized hosts. Risky exposed services become network-exposure gaps; services with known CVEs become vulnerability-management findings. Passive — no scanning is performed.",
  fixture: "lab/fixtures/exposed-services/shodan-export.json",
  parse: parseExposedServices,
  summaryMessage: (s) => `Exposed services: ${s.services} internet-facing services`,
  cisControls: ["7", "12"],
};
