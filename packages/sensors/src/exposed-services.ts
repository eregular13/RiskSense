import { NETWORK_SECURITY, VULN_MGMT } from "./common-controls";
import {
  buildFinding,
  hostInScope,
  parseRecords,
  type IngestContext,
  type IngestResult,
  type ReportSensor,
} from "./ingest";
import { fieldGetter } from "./util";

const RISKY_PORTS = new Set([
  21, 23, 25, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 9300, 11211, 27017,
]);
const RISKY_PRODUCT =
  /(rdp|remote desktop|smb|netbios|telnet|vnc|ftp|elasticsearch|kibana|redis|mongodb|mysql|postgres|mssql|sql server|memcached|docker|couchdb|rsync|ldap)/i;

/**
 * Exposed-service discovery (passive OSINT): ingest a Shodan/Censys export of
 * internet-facing services for the engagement's authorized hosts/org. Exposed
 * risky services map to network-exposure gaps; only Shodan-**verified** CVEs map
 * to vulnerability management (unverified CPE-inferred CVEs are noted but not
 * promoted to a confirmed vulnerability). Passive — no scanning is performed.
 */
export function parseExposedServices(raw: string, ctx: IngestContext): IngestResult {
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
    if (!hostInScope(host, ctx) && !(ip && hostInScope(ip, ctx))) continue;
    services += 1;

    const portRaw = get("port", "port_number").replace(/[^0-9]/g, "");
    const port = portRaw ? Number(portRaw) : 0;
    const product = get("product", "service", "service_name", "banner", "transport");
    const { verified, unverified } = collectCves(row, get);
    const riskyService = RISKY_PORTS.has(port) || RISKY_PRODUCT.test(product);
    const web = [80, 443, 8080, 8443].includes(port);

    if (verified.length) {
      findings.push(
        buildFinding({
          ctx,
          source: "exposed_services",
          severity: "high",
          title: `Exposed service with confirmed CVE: ${product || "service"} on ${host}:${port || "?"}`,
          description: `Internet-facing ${product || "service"} on ${host}${ip ? ` (${ip})` : ""} port ${port || "?"} is affected by ${verified.join(", ")}.`,
          asset: `${host}:${port || "?"}`,
          cve: verified,
          tags: ["exposed-services", "osint", "external", "cve"],
          mappedControls: [VULN_MGMT],
          raw: row,
        }),
      );
      continue;
    }

    const unverifiedNote = unverified.length
      ? ` Shodan also reports ${unverified.join(", ")} as possible (CPE-inferred, unverified) — confirm with an authenticated scan.`
      : "";
    findings.push(
      buildFinding({
        ctx,
        source: "exposed_services",
        severity: riskyService ? "high" : web ? "low" : "medium",
        title: `Exposed service: ${product || "service"} on ${host}:${port || "?"}`,
        description:
          `${product || "A service"} is exposed to the internet on ${host}${ip ? ` (${ip})` : ""} port ${port || "?"}. ${
            riskyService
              ? "This is a high-risk service that should not be internet-facing; restrict access to a VPN/allowlist."
              : "Confirm the exposure is required and access-restricted."
          }${unverifiedNote}`,
        asset: `${host}:${port || "?"}`,
        cve: unverified,
        tags: ["exposed-services", "osint", "external", unverified.length ? "cve-unverified" : "", get("org", "organization").toLowerCase()].filter(
          Boolean,
        ),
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

/**
 * Confirmed vs. unverified CVEs. Only reads `vulns.CVE-*` keys (so a CVE-shaped
 * string in an unrelated field never fabricates a vulnerability). Shodan marks
 * many `vulns` entries as CPE guesses via `verified:false`; those are reported
 * as "possible", not confirmed. An operator-provided `vulns`/`cve` column is
 * treated as confirmed.
 */
function collectCves(
  row: Record<string, string>,
  get: (...keys: string[]) => string,
): { verified: string[]; unverified: string[] } {
  const verified = new Set<string>();
  const unverified = new Set<string>();

  // Operator-provided list (CSV column) -> treated as confirmed.
  for (const token of get("vulns", "cve", "cves", "vulnerabilities").split(/[,\s]+/)) {
    if (/^cve-\d{4}-\d+$/i.test(token)) verified.add(token.toUpperCase());
  }
  // Flattened Shodan JSON: vulns.CVE-2021-23017.verified = "true"|"false".
  for (const key of Object.keys(row)) {
    const match = key.match(/^vulns\.(cve-\d{4}-\d+)(?:\.|$)/i);
    if (!match) continue;
    const cve = match[1]!.toUpperCase();
    const isVerified = row[`vulns.${match[1]!.toLowerCase()}.verified`] === "true";
    if (isVerified) verified.add(cve);
    else if (!verified.has(cve)) unverified.add(cve);
  }
  return { verified: [...verified], unverified: [...unverified].filter((cve) => !verified.has(cve)) };
}

export const exposedServicesSensor: ReportSensor = {
  id: "exposed_services",
  label: "Exposed services (Shodan/Censys)",
  detail:
    "Ingest-only. Import a Shodan/Censys export (JSON, JSONL, or CSV) of internet-facing services for the engagement's authorized hosts. Risky exposed services become network-exposure gaps; only Shodan-verified CVEs become vulnerability findings. Passive — no scanning is performed.",
  fixture: "lab/fixtures/exposed-services/shodan-export.json",
  parse: parseExposedServices,
  summaryMessage: (s) => `Exposed services: ${s.services} internet-facing services`,
  cisControls: ["7", "12"],
};
