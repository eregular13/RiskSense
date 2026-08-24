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

// Non-registry (collect-time) sensors and the CIS controls they evidence.
const NON_REGISTRY_COVERAGE: Array<{ id: string; label: string; cisControls: string[] }> = [
  { id: nucleiHealth().id, label: nucleiHealth().label, cisControls: ["7", "16"] },
  { id: securityOnionHealth().id, label: securityOnionHealth().label, cisControls: ["8", "10", "13"] },
  { id: openAntHealth().id, label: openAntHealth().label, cisControls: ["16"] },
  { id: externalHealth().id, label: externalHealth().label, cisControls: ["2"] },
];

export type CisControlCoverage = CisControl & {
  covered: boolean;
  sensors: Array<{ id: string; label: string }>;
};

export type CisCoverage = {
  controls: CisControlCoverage[];
  totalControls: number;
  coveredControls: number;
  totalSafeguards: number;
};

/** Compute which of the 18 CIS v8.1 Controls have at least one sensor producing evidence. */
export function cisCoverage(): CisCoverage {
  const byControl = new Map<string, Array<{ id: string; label: string }>>();
  const add = (control: string, sensor: { id: string; label: string }) => {
    const list = byControl.get(control) ?? [];
    if (!list.some((s) => s.id === sensor.id)) list.push(sensor);
    byControl.set(control, list);
  };

  for (const sensor of REPORT_SENSORS) {
    for (const control of sensor.cisControls ?? []) add(control, { id: sensor.id, label: sensor.label });
  }
  for (const sensor of NON_REGISTRY_COVERAGE) {
    for (const control of sensor.cisControls) add(control, { id: sensor.id, label: sensor.label });
  }

  const controls = CIS_CONTROLS.map((control) => {
    const sensors = byControl.get(control.control) ?? [];
    return { ...control, covered: sensors.length > 0, sensors };
  });

  return {
    controls,
    totalControls: controls.length,
    coveredControls: controls.filter((c) => c.covered).length,
    totalSafeguards: CIS_CONTROLS.reduce((sum, c) => sum + c.safeguards, 0),
  };
}
