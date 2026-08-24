import type { ReportSensor } from "./ingest";
import { assetInventorySensor } from "./asset-inventory";
import { attackSurfaceSensor } from "./attack-surface";
import { attestationSensor } from "./attestation";
import { backupSensor } from "./backup";
import { breachExposureSensor } from "./breach-exposure";
import { exposedServicesSensor } from "./exposed-services";
import { bloodhoundSensor } from "./bloodhound";
import { edrSensor } from "./edr";
import { forestDruidHealth, parseForestDruid } from "./forest-druid";
import { iacSensor } from "./iac";
import { netDeviceSensor } from "./netdevice";
import { pentestSensor } from "./pentest";
import { prowlerSensor } from "./prowler";
import { purpleKnightHealth, parsePurpleKnight } from "./purple-knight";
import { scaSensor } from "./sca";
import { scapSensor } from "./scap";
import { scubaHealth, parseScubaResults } from "./scuba";
import { scubaGogglesSensor } from "./scubagoggles";
import { secretsSensor } from "./secrets";
import { trainingSensor } from "./training";
import { trivySensor } from "./trivy";
import { vendorRiskSensor } from "./vendor-risk";
import { vulnScannerSensor } from "./vuln-scanner";

// The three original report sensors, adapted to the registry descriptor so the
// engine, web UI, MCP server, and health list can treat every report sensor
// uniformly.
const scubaSensor: ReportSensor = {
  id: "scuba",
  label: "CISA SCuBA — M365 (ScubaGear)",
  detail: scubaHealth().detail,
  fixture: "lab/fixtures/scuba/ScubaResults.json",
  parse: (raw, ctx) => {
    const r = parseScubaResults(raw, ctx.engagementId, ctx.artifactPath);
    return { findings: r.findings, summary: { ...r.summary } };
  },
  summaryMessage: (s) =>
    `SCuBA ${s.tenant}: ${s.failures} fail, ${s.warnings} warn, ${s.passes} pass across ${s.policies} policies`,
  cisControls: ["3", "4", "6", "9"],
};

const purpleKnightSensor: ReportSensor = {
  id: "purple_knight",
  label: "Purple Knight (AD)",
  detail: purpleKnightHealth().detail,
  fixture: "lab/fixtures/purple-knight/purple-knight-indicators.csv",
  parse: (raw, ctx) => {
    const r = parsePurpleKnight(raw, ctx.engagementId, ctx.artifactPath);
    return { findings: r.findings, summary: { ...r.summary } };
  },
  summaryMessage: (s) =>
    `Purple Knight ${s.forest}: ${s.failed} failed (${s.iocs} IOC), ${s.passed} passed across ${s.indicators} indicators`,
  cisControls: ["4", "5", "6", "8"],
};

const forestDruidSensor: ReportSensor = {
  id: "forest_druid",
  label: "Forest Druid (Tier 0)",
  detail: forestDruidHealth().detail,
  fixture: "lab/fixtures/forest-druid/forest-druid-tier0-paths.csv",
  parse: (raw, ctx) => {
    const r = parseForestDruid(raw, ctx.engagementId, ctx.artifactPath);
    return { findings: r.findings, summary: { ...r.summary } };
  },
  summaryMessage: (s) =>
    `Forest Druid ${s.forest}: ${s.risky} risky Tier 0 path(s), ${s.approved} approved across ${s.paths} relationships`,
  cisControls: ["5"],
};

export const REPORT_SENSORS: ReportSensor[] = [
  scubaSensor,
  purpleKnightSensor,
  forestDruidSensor,
  prowlerSensor,
  vulnScannerSensor,
  scapSensor,
  trivySensor,
  scaSensor,
  iacSensor,
  secretsSensor,
  scubaGogglesSensor,
  bloodhoundSensor,
  // CIS v8.1 blind-spot coverage
  attestationSensor,
  assetInventorySensor,
  backupSensor,
  edrSensor,
  netDeviceSensor,
  vendorRiskSensor,
  trainingSensor,
  pentestSensor,
  // External attack surface / OSINT (passive, authorized public-source discovery)
  attackSurfaceSensor,
  exposedServicesSensor,
  breachExposureSensor,
];

export function getReportSensor(id: string): ReportSensor | undefined {
  return REPORT_SENSORS.find((sensor) => sensor.id === id);
}
