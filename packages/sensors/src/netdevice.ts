import { NETWORK_DEVICE_MGMT } from "./common-controls";
import {
  buildFinding,
  normalizeToolSeverity,
  parseRecords,
  statusIn,
  type IngestResult,
  type ReportSensor,
} from "./ingest";
import { fieldGetter } from "./util";

/** Network device configuration audit (Nipper, RANCID/Batfish, router/firewall hardening checks). */
export function parseNetDevice(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["findings", "checks", "results", "devices", "items"],
    headerHints: ["device", "check", "finding", "severity", "status"],
  });

  let checks = 0;
  let failed = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const device = get("device", "host", "hostname", "asset");
    const check = get("check", "finding", "title", "rule", "description");
    if (!device && !check) continue;
    recognized += 1;
    checks += 1;
    if (statusIn(get("status", "result", "outcome"), ["pass", "passed", "ok", "compliant", "not applicable", "n/a"])) {
      continue;
    }
    failed += 1;

    findings.push(
      buildFinding({
        ctx,
        source: "netdevice",
        severity: normalizeToolSeverity(get("severity", "risk") || "medium"),
        title: `${device || "Network device"}: ${check || "insecure configuration"}`,
        description:
          `${check || "A network device configuration check failed"}.` +
          (get("recommendation", "remediation", "fix") ? ` ${get("recommendation", "remediation", "fix")}` : ""),
        asset: device || "Network device",
        tags: ["netdevice", "network-infrastructure", get("category", "type").toLowerCase()].filter(Boolean),
        mappedControls: [NETWORK_DEVICE_MGMT],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized network device audit: expected a 'Device'/'Check' column.");
  }

  return { findings, summary: { checks, failed } };
}

export const netDeviceSensor: ReportSensor = {
  id: "netdevice",
  label: "Network device audit",
  detail:
    "Ingest a network device configuration audit (CSV or JSON, e.g. Nipper, RANCID/Batfish, router/switch/firewall hardening). Failed checks become network-infrastructure control gaps.",
  fixture: "lab/fixtures/netdevice/network-device-audit.csv",
  parse: parseNetDevice,
  summaryMessage: (s) => `Network device audit: ${s.failed} failed of ${s.checks} checks`,
  cisControls: ["12"],
};
