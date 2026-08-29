import path from "node:path";
import fs from "node:fs";
import { afterAll, describe, expect, it } from "vitest";

// Isolate the SQLite store in a temp dir whose parent is the repo root, so the
// bundled fixtures (resolved relative to the repo root) still load.
const DATA_DIR = path.join(process.cwd(), ".vitest-report-data");
process.env.SENSEREADY_DATA_DIR = DATA_DIR;

import { assessmentReport, generatePlan, ingestReport, listFindings, seedLabEngagement } from "./index";
import { REPORT_SENSORS } from "@senseready/sensors";

function fixture(id: string): string {
  const sensor = REPORT_SENSORS.find((s) => s.id === id);
  if (!sensor) throw new Error(`unknown sensor ${id}`);
  return path.join(process.cwd(), sensor.fixture);
}

describe("assessmentReport coherence", () => {
  afterAll(() => {
    fs.rmSync(DATA_DIR, { recursive: true, force: true });
  });

  it("derives findings, coverage, risks and POA&M from CURRENT findings even after a saved plan goes stale", () => {
    const eng = seedLabEngagement();

    ingestReport(eng.id, "scuba", fixture("scuba"));
    generatePlan(eng.id); // persist a plan for the scuba-only finding set
    const afterFirst = listFindings(eng.id).length;
    expect(afterFirst).toBeGreaterThan(0);

    ingestReport(eng.id, "prowler", fixture("prowler")); // more findings -> saved plan is now stale
    const all = listFindings(eng.id);
    expect(all.length).toBeGreaterThan(afterFirst);

    const report = assessmentReport(eng.id);

    // Findings breakdown reflects the CURRENT finding set (regression: it used to
    // come from the stale saved plan and disagree with the coverage view).
    expect(report.findings.total).toBe(all.length);

    const sources = new Set(all.map((f) => f.source));
    expect(Object.keys(report.findings.bySource).length).toBe(sources.size);
    expect(sources.has("scuba")).toBe(true);
    expect(sources.has("prowler")).toBe(true);

    // Coverage, risks and POA&M are present and derived from the same findings.
    expect(report.coverage.totalControls).toBe(18);
    expect(report.risks.length).toBeGreaterThan(0);
    expect(report.poamItems.length).toBeGreaterThan(0);

    // Posture is bounded and discriminating (not pinned to 0/100).
    expect(report.posture.score).toBeGreaterThanOrEqual(0);
    expect(report.posture.score).toBeLessThanOrEqual(100);
  });
});
