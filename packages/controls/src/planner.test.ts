import { applyMappings, buildGrcPlan, computePosture, mapFinding } from "./planner";
import type { Finding } from "@senseready/schema";

function finding(partial: Partial<Finding>): Finding {
  return {
    id: partial.id ?? "f1",
    engagementId: "e1",
    source: partial.source ?? "nuclei",
    severity: partial.severity ?? "high",
    title: partial.title ?? "Test finding",
    description: partial.description ?? "desc",
    asset: partial.asset ?? "localhost",
    cwe: partial.cwe ?? [],
    cve: partial.cve ?? [],
    tags: partial.tags ?? [],
    evidenceRef: partial.evidenceRef ?? null,
    observedAt: "2026-08-23T00:00:00.000Z",
    raw: {},
    mappedControls: [],
    createdAt: "2026-08-23T00:00:00.000Z",
    ...partial,
  };
}

describe("mapFinding", () => {
  it("maps SQL injection to secure coding controls", () => {
    const mapped = mapFinding(finding({ cwe: ["CWE-89"], source: "openant" }));
    expect(mapped.some((control) => control.iso === "A.8.28")).toBe(true);
    expect(mapped.some((control) => control.cis.startsWith("CIS 16"))).toBe(true);
  });

  it("maps Security Onion logging gaps", () => {
    const mapped = mapFinding(
      finding({
        source: "security_onion",
        tags: ["logging", "missing-logs"],
        severity: "medium",
      }),
    );
    expect(mapped.some((control) => control.iso === "A.8.15")).toBe(true);
  });

  it("falls back to vulnerability management", () => {
    const mapped = mapFinding(finding({ tags: ["unrecognized-xyz"] }));
    expect(mapped[0]?.iso).toBe("A.8.8");
  });
});

describe("control bucketing determinism", () => {
  const controlA = {
    cis: "CIS 6.5",
    nist: "PR.AA-03",
    iso: "A.8.5",
    title: "Cloud identity and MFA baseline",
    rationale: "r1",
    treatment: "t1",
  };
  const controlB = { ...controlA, title: "Hybrid identity hardening", rationale: "r2", treatment: "t2" };

  it("keeps controls with the same CIS/NIST/ISO triple but different titles separate", () => {
    const findings = applyMappings([
      finding({ id: "s1", source: "scuba", severity: "high", mappedControls: [controlA] }),
      finding({ id: "p1", source: "purple_knight", severity: "high", mappedControls: [controlB] }),
    ]);
    const plan = buildGrcPlan("e1", findings);
    expect(plan.summary.controlCount).toBe(2);
    expect(plan.controls.map((control) => control.title).sort()).toEqual([
      "Cloud identity and MFA baseline",
      "Hybrid identity hardening",
    ]);
  });

  it("merges findings that map to the identical control and keeps the worst severity", () => {
    const findings = applyMappings([
      finding({ id: "f1", source: "forest_druid", severity: "critical", mappedControls: [controlA] }),
      finding({ id: "f2", source: "forest_druid", severity: "high", mappedControls: [controlA] }),
    ]);
    const plan = buildGrcPlan("e1", findings);
    expect(plan.summary.controlCount).toBe(1);
    expect(plan.controls[0]?.findingCount).toBe(2);
    expect(plan.controls[0]?.highestSeverity).toBe("critical");
  });
});

describe("computePosture", () => {
  it("scores 100 / A+ when there are no gaps, and drops with severity-weighted gaps", () => {
    const clean = buildGrcPlan("e1", applyMappings([finding({ severity: "low", tags: ["ssl"] })]));
    expect(computePosture(clean).score).toBe(100);
    expect(computePosture(clean).grade).toBe("A+");

    const gappy = buildGrcPlan(
      "e1",
      applyMappings([
        finding({ id: "a", severity: "critical", cwe: ["CWE-89"], source: "openant" }),
        finding({ id: "b", severity: "high", tags: ["auth", "bruteforce"], source: "security_onion" }),
      ]),
    );
    const posture = computePosture(gappy);
    expect(posture.score).toBeLessThan(100);
    expect(["A+", "A", "B", "C", "D", "F"]).toContain(posture.grade);
  });
});

describe("buildGrcPlan", () => {
  it("creates risks, nonconformities, evidence, and treatments", () => {
    const findings = applyMappings([
      finding({
        id: "a",
        severity: "critical",
        cwe: ["CWE-89"],
        source: "openant",
        title: "SQL injection in checkout",
      }),
      finding({
        id: "b",
        severity: "low",
        tags: ["ssl"],
        source: "nuclei",
        title: "TLS configuration",
      }),
    ]);
    const plan = buildGrcPlan("e1", findings);
    expect(plan.summary.findingCount).toBe(2);
    expect(plan.risks.length).toBeGreaterThan(0);
    expect(plan.evidence).toHaveLength(2);
    expect(plan.nonconformities.length).toBeGreaterThan(0);
    expect(plan.treatments.length).toBeGreaterThan(0);
    expect(plan.narrative).toMatch(/ISO\/IEC 27001/);
  });
});
