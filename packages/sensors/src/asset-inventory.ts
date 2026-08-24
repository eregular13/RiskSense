import { ASSET_INVENTORY } from "./common-controls";
import { buildFinding, parseRecords, statusIn, type IngestResult, type ReportSensor } from "./ingest";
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
    const statusText = get("status", "management", "state").toLowerCase();
    const managedField = get("managed");
    const authorizedField = get("authorized", "authorised");
    // Descriptive status words ("unmanaged" contains "managed", so match explicitly)…
    const wordUnauthorized = /(unauthorized|unauthorised|rogue|denied|unapproved)/.test(statusText);
    const wordUnmanaged = /(unmanaged|unknown|not[\s-]?managed|not[\s-]?authorized)/.test(statusText) || wordUnauthorized;
    // …or explicit boolean managed/authorized columns.
    const fieldUnmanaged = managedField !== "" && statusIn(managedField, ["false", "no", "n", "0"]);
    const fieldUnauthorized = authorizedField !== "" && statusIn(authorizedField, ["false", "no", "n", "0", "denied"]);

    const unauthorized = wordUnauthorized || fieldUnauthorized;
    const unmanaged = wordUnmanaged || fieldUnmanaged || unauthorized;
    if (!unmanaged) continue;
    const status = statusText || (fieldUnauthorized ? "unauthorized" : "unmanaged");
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
