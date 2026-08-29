import type { MappedControl } from "@senseready/schema";
import { AUDIT_LOGGING, DATA_PROTECTION, IAM_LEAST_PRIVILEGE, SECURE_CONFIG } from "./common-controls";
import type { IngestResult, ReportSensor } from "./ingest";
import { parseScubaResults } from "./scuba";

// Google Workspace baseline product groups (from Control IDs like
// GWS.GMAIL.1.1v0.1) mapped to shared CIS/NIST/ISO controls.
const GWS_CONTROL_MAP: Record<string, MappedControl> = {
  COMMONCONTROLS: IAM_LEAST_PRIVILEGE,
  GMAIL: SECURE_CONFIG,
  DRIVEDOCS: DATA_PROTECTION,
  CALENDAR: DATA_PROTECTION,
  GROUPS: IAM_LEAST_PRIVILEGE,
  MEET: DATA_PROTECTION,
  SITES: DATA_PROTECTION,
  CHAT: DATA_PROTECTION,
  CLASSROOM: SECURE_CONFIG,
  RULES: AUDIT_LOGGING,
};

export function parseScubaGoggles(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const result = parseScubaResults(raw, ctx.engagementId, ctx.artifactPath, {
    source: "scubagoggles",
    platformTag: "google-workspace",
    controlMap: GWS_CONTROL_MAP,
    fallbackControl: SECURE_CONFIG,
  });
  const { policies, failures, warnings, passes } = result.summary;
  return { findings: result.findings, summary: { policies, failures, warnings, passes } };
}

export const scubaGogglesSensor: ReportSensor = {
  id: "scubagoggles",
  label: "CISA SCuBA — Google (ScubaGoggles)",
  detail:
    "Ingest-only. Import a ScubaGoggles (Google Workspace) ScubaResults.json. Failing SHALL/SHOULD baseline policies become control gaps. SenseReady does not assess a live tenant.",
  fixture: "lab/fixtures/scubagoggles/ScubaResults.json",
  parse: parseScubaGoggles,
  summaryMessage: (s) =>
    `ScubaGoggles: ${s.failures} failed, ${s.warnings} warnings, ${s.passes} passed across ${s.policies} policies`,
  cisControls: ["3", "4", "6", "8"],
};
