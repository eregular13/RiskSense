import type { Finding } from "@senseready/schema";
import { nucleiHealth } from "./nuclei";
import { openAntHealth } from "./openant";
import { REPORT_SENSORS } from "./registry";
import { securityOnionHealth } from "./security-onion";
import { externalHealth } from "./external";

export type CisControl = { control: string; title: string; safeguards: number };

// CIS Controls v8.1 — 18 Controls, 153 Safeguards.
export const CIS_CONTROLS: CisControl[] = [
  { control: "1", title: "Inventory and Control of Enterprise Assets", safeguards: 5 },
  { control: "2", title: "Inventory and Control of Software Assets", safeguards: 7 },
  { control: "3", title: "Data Protection", safeguards: 14 },
  { control: "4", title: "Secure Configuration of Enterprise Assets and Software", safeguards: 12 },
  { control: "5", title: "Account Management", safeguards: 6 },
  { control: "6", title: "Access Control Management", safeguards: 8 },
  { control: "7", title: "Continuous Vulnerability Management", safeguards: 7 },
  { control: "8", title: "Audit Log Management", safeguards: 12 },
  { control: "9", title: "Email and Web Browser Protections", safeguards: 7 },
  { control: "10", title: "Malware Defenses", safeguards: 7 },
  { control: "11", title: "Data Recovery", safeguards: 5 },
  { control: "12", title: "Network Infrastructure Management", safeguards: 8 },
  { control: "13", title: "Network Monitoring and Defense", safeguards: 11 },
  { control: "14", title: "Security Awareness and Skills Training", safeguards: 9 },
  { control: "15", title: "Service Provider Management", safeguards: 7 },
  { control: "16", title: "Application Software Security", safeguards: 14 },
  { control: "17", title: "Incident Response Management", safeguards: 9 },
  { control: "18", title: "Penetration Testing", safeguards: 5 },
];

// Sources whose evidence is self-reported rather than independently observed.
const SELF_ASSERTED_SOURCES = new Set(["attestation"]);

// Non-registry (collect-time) sensors and the CIS controls they evidence.
const NON_REGISTRY_COVERAGE: Array<{ id: string; label: string; cisControls: string[] }> = [
  { id: nucleiHealth().id, label: nucleiHealth().label, cisControls: ["7", "16"] },
  { id: securityOnionHealth().id, label: securityOnionHealth().label, cisControls: ["8", "10", "13"] },
  { id: openAntHealth().id, label: openAntHealth().label, cisControls: ["16"] },
  { id: externalHealth().id, label: externalHealth().label, cisControls: ["2"] },
];

export type CoverageTier = "evidenced" | "self_asserted" | "none";

export type CisControlCoverage = CisControl & {
  tier: CoverageTier;
  sensors: Array<{ id: string; label: string; selfAsserted: boolean }>;
};

export type CisCoverage = {
  /** "supported" = sensor capability (not client-specific); "engagement" = computed from ingested findings. */
  mode: "supported" | "engagement";
  controls: CisControlCoverage[];
  totalControls: number;
  totalSafeguards: number;
  evidencedControls: number;
  selfAssertedControls: number;
  blindSpots: number;
};

function build(
  mode: "supported" | "engagement",
  contributions: Array<{ control: string; id: string; label: string; selfAsserted: boolean }>,
): CisCoverage {
  const byControl = new Map<string, CisControlCoverage["sensors"]>();
  for (const c of contributions) {
    const list = byControl.get(c.control) ?? [];
    if (!list.some((s) => s.id === c.id)) list.push({ id: c.id, label: c.label, selfAsserted: c.selfAsserted });
    byControl.set(c.control, list);
  }

  const controls = CIS_CONTROLS.map((control) => {
    const sensors = byControl.get(control.control) ?? [];
    const tier: CoverageTier = sensors.some((s) => !s.selfAsserted)
      ? "evidenced"
      : sensors.length
        ? "self_asserted"
        : "none";
    return { ...control, tier, sensors };
  });

  return {
    mode,
    controls,
    totalControls: controls.length,
    totalSafeguards: CIS_CONTROLS.reduce((sum, c) => sum + c.safeguards, 0),
    evidencedControls: controls.filter((c) => c.tier === "evidenced").length,
    selfAssertedControls: controls.filter((c) => c.tier === "self_asserted").length,
    blindSpots: controls.filter((c) => c.tier === "none").length,
  };
}

/**
 * Capability coverage: which of the 18 CIS v8.1 Controls a configured sensor
 * *could* evidence. This is NOT per-client assurance — an engagement only covers
 * a control once a report is actually ingested (see {@link cisCoverageForFindings}).
 */
export function cisCoverage(): CisCoverage {
  const contributions: Array<{ control: string; id: string; label: string; selfAsserted: boolean }> = [];
  for (const sensor of REPORT_SENSORS) {
    const selfAsserted = SELF_ASSERTED_SOURCES.has(sensor.id);
    for (const control of sensor.cisControls ?? []) {
      contributions.push({ control, id: sensor.id, label: sensor.label, selfAsserted });
    }
  }
  for (const sensor of NON_REGISTRY_COVERAGE) {
    for (const control of sensor.cisControls) {
      contributions.push({ control, id: sensor.id, label: sensor.label, selfAsserted: false });
    }
  }
  return build("supported", contributions);
}

function cisFamily(cis: string): string {
  return cis.replace(/^cis\s*/i, "").trim().split(".")[0] ?? "";
}

/** Engagement-scoped coverage: computed from the findings actually ingested. */
export function cisCoverageForFindings(findings: Finding[]): CisCoverage {
  const contributions: Array<{ control: string; id: string; label: string; selfAsserted: boolean }> = [];
  for (const finding of findings) {
    const selfAsserted = SELF_ASSERTED_SOURCES.has(finding.source);
    for (const control of finding.mappedControls) {
      const family = cisFamily(control.cis);
      if (!family) continue;
      contributions.push({ control: family, id: finding.source, label: finding.source, selfAsserted });
    }
  }
  return build("engagement", contributions);
}
