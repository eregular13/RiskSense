export { AuthorizationError, ScopeError } from "@senseready/schema";
export {
  assertEngagementRunnable,
  assertNetworkScope,
  assertRepoInScope,
  assertRepoScope,
  assertTargetInScope,
  hostMatches,
  ipInCidr,
  isHostInScope,
  parseTargetHost,
} from "./scope";
export { nucleiHealth, parseNucleiJsonl, runNuclei } from "./nuclei";
export {
  collectSecurityOnion,
  securityOnionConfig,
  securityOnionHealth,
} from "./security-onion";
export { ingestOpenAnt, openAntHealth, parseOpenAntJson } from "./openant";
export { externalHealth, ingestExternal, parseExternal } from "./external";
export { ingestScuba, mapScubaControl, parseScubaResults, scubaHealth } from "./scuba";
export {
  ingestPurpleKnight,
  mapPurpleKnightControl,
  parsePurpleKnight,
  purpleKnightHealth,
} from "./purple-knight";
export {
  forestDruidHealth,
  ingestForestDruid,
  mapForestDruidControl,
  parseForestDruid,
} from "./forest-druid";
export { parseCsvRecords, parseJsonRecords, redact, stripBom } from "./util";

// Report-ingest framework + registry (the extensible path for new system types).
export {
  buildFinding,
  normalizeToolSeverity,
  normalizeToken,
  statusIn,
  parseRecords,
  type IngestContext,
  type IngestResult,
  type IngestSummary,
  type ReportSensor,
} from "./ingest";
export { REPORT_SENSORS, getReportSensor } from "./registry";
export { cisCoverage, cisCoverageForFindings, CIS_CONTROLS, type CisCoverage } from "./cis-coverage";
export { parseAttestation } from "./attestation";
export { parseAssetInventory } from "./asset-inventory";
export { parseBackup } from "./backup";
export { parseEdr } from "./edr";
export { parseNetDevice } from "./netdevice";
export { parseVendorRisk } from "./vendor-risk";
export { parseTraining } from "./training";
export { parsePentest } from "./pentest";
export { parseAttackSurface } from "./attack-surface";
export { parseExposedServices } from "./exposed-services";
export { parseBreachExposure } from "./breach-exposure";
export { parseProwler } from "./prowler";
export { parseVulnScanner } from "./vuln-scanner";
export { parseScap } from "./scap";
export { parseTrivy } from "./trivy";
export { parseSca } from "./sca";
export { parseIac } from "./iac";
export { parseSecrets } from "./secrets";
export { parseScubaGoggles } from "./scubagoggles";
export { parseBloodHound } from "./bloodhound";

import type { SensorHealth } from "@senseready/schema";
import { externalHealth } from "./external";
import { nucleiHealth } from "./nuclei";
import { openAntHealth } from "./openant";
import { securityOnionHealth } from "./security-onion";
import { REPORT_SENSORS } from "./registry";

export function allSensorHealth(): SensorHealth[] {
  return [
    nucleiHealth(),
    securityOnionHealth(),
    openAntHealth(),
    externalHealth(),
    ...REPORT_SENSORS.map((sensor) => ({
      id: sensor.id,
      label: sensor.label,
      status: "ready" as const,
      detail: sensor.detail,
    })),
  ];
}
