import { ASSET_INVENTORY } from "./common-controls";
import { buildFinding, parseRecords, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

export function parseAssetInventory(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["assets", "inventory", "devices", "items", "results"],
    headerHints: ["asset", "hostname", "ip", "ip address", "status", "type"],
  });

  let assets = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const name = get("asset", "hostname", "name", "host", "ip", "ip address", "mac");
    if (!name) continue;
    recognized += 1;
    assets += 1;
    const status = get("status", "management", "state", "managed", "authorized").toLowerCase();
    // Match the negative statuses explicitly ("unmanaged" contains "managed").
    const flagged = /(unmanaged|unauthorized|unknown|rogue|unapproved|denied|not[\s-]?managed|not[\s-]?authorized)/.test(status);
    if (!flagged) continue;

    const unauthorized = /(unauthorized|rogue|denied|unapproved)/.test(status);
    findings.push(
      buildFinding({
        ctx,
        source: "asset_inventory",
        severity: unauthorized ? "high" : "medium",
        title: `${unauthorized ? "Unauthorized" : "Unmanaged"} asset: ${name}`,
        description:
          `Asset "${name}"${get("type", "device type") ? ` (${get("type", "device type")})` : ""} is ${status || "not marked as managed"}.` +
          " It is not covered by the authorized/managed enterprise asset inventory.",
        asset: name,
        tags: ["asset-inventory", "unmanaged", get("type", "device type").toLowerCase()].filter(Boolean),
        mappedControls: [ASSET_INVENTORY],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized asset inventory export: expected an 'Asset'/'Hostname'/'IP' column.");
  }

  return { findings, summary: { assets, unmanaged: findings.length } };
}

export const assetInventorySensor: ReportSensor = {
  id: "asset_inventory",
  label: "Asset inventory",
  detail:
    "Ingest an enterprise asset inventory / discovery export (CSV or JSON, e.g. nmap, a CMDB, or cloud/AD asset list). Unmanaged and unauthorized assets become inventory-control gaps.",
  fixture: "lab/fixtures/asset-inventory/asset-inventory.csv",
  parse: parseAssetInventory,
  summaryMessage: (s) => `Asset inventory: ${s.unmanaged} unmanaged/unauthorized of ${s.assets} assets`,
  cisControls: ["1"],
};
