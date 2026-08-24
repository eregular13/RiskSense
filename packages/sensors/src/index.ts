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

import type { SensorHealth } from "@senseready/schema";
import { externalHealth } from "./external";
import { forestDruidHealth } from "./forest-druid";
import { nucleiHealth } from "./nuclei";
import { openAntHealth } from "./openant";
import { purpleKnightHealth } from "./purple-knight";
import { scubaHealth } from "./scuba";
import { securityOnionHealth } from "./security-onion";

export function allSensorHealth(): SensorHealth[] {
  return [
    nucleiHealth(),
    securityOnionHealth(),
    openAntHealth(),
    externalHealth(),
    scubaHealth(),
    purpleKnightHealth(),
    forestDruidHealth(),
  ];
}
