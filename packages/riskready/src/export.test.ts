import { buildExportBundle } from "./index";
import type { Engagement, GrcPlan } from "@senseready/schema";

const engagement: Engagement = {
  id: "eng_test",
  clientName: "ClearStream Payments Ltd",
  title: "Lab assessment",
  status: "ready",
  notes: "",
  authorization: {
    authorizedBy: "Reid",
    authorizedAt: "2026-08-23T00:00:00.000Z",
    roeNotes: "Lab only",
    acknowledged: true,
  },
  scope: { hosts: ["localhost"], cidrs: [], repoPaths: [] },
  createdAt: "2026-08-23T00:00:00.000Z",
  updatedAt: "2026-08-23T00:00:00.000Z",
};

const plan = {
  id: "plan_test",
  engagementId: engagement.id,
  createdAt: "2026-08-23T00:00:00.000Z",
  summary: {
    findingCount: 1,
    bySeverity: { critical: 1 },
    bySource: { openant: 1 },
    controlCount: 1,
    gapCount: 1,
    riskCount: 1,
  },
  controls: [
    {
      key: "A.8.28|CIS 16.12|PR.PS-06|Secure coding",
      cis: "CIS 16.12",
      nist: "PR.PS-06",
      iso: "A.8.28",
      title: "Secure coding",
      status: "gap",
      findingCount: 1,
      highestSeverity: "critical",
      rationale: "Injection",
      treatment: "Parameterize queries",
    },
  ],
  risks: [
    {
      id: "RSK-SEN-001",
      title: "Secure coding gap",
      description: "SQL injection in checkout",
      likelihood: "ALMOST_CERTAIN",
      impact: "SEVERE",
      inherentScore: 25,
      relatedFindingIds: ["f1"],
      mappedControls: [
        {
          cis: "CIS 16.12",
          nist: "PR.PS-06",
          iso: "A.8.28",
          title: "Secure coding",
          rationale: "Injection",
          treatment: "Parameterize queries",
        },
      ],
    },
  ],
  nonconformities: [
    {
      id: "NC-SEN-001",
      title: "Nonconformity: A.8.28",
      severity: "critical",
      control: {
        cis: "CIS 16.12",
        nist: "PR.PS-06",
        iso: "A.8.28",
        title: "Secure coding",
        rationale: "Injection",
        treatment: "Parameterize queries",
      },
      evidence: "openant: SQL injection",
      findingIds: ["f1"],
    },
  ],
  evidence: [
    {
      id: "EVD-SEN-001",
      title: "openant — SQL injection",
      evidenceType: "code-review",
      sourceSystem: "openant",
      sourceReference: "report.json",
      collectionMethod: "SenseReady sensor bridge",
      findingIds: ["f1"],
      artifactPath: "report.json",
    },
  ],
  treatments: [
    {
      id: "TRT-SEN-001",
      title: "Treat A.8.28",
      description: "Parameterize queries",
      priority: "critical",
      control: {
        cis: "CIS 16.12",
        nist: "PR.PS-06",
        iso: "A.8.28",
        title: "Secure coding",
        rationale: "Injection",
        treatment: "Parameterize queries",
      },
      actions: [
        {
          title: "Remediate",
          description: "Parameterize queries",
          priority: "critical",
        },
      ],
    },
  ],
  narrative: "Mapped 1 finding.",
} as GrcPlan;

describe("buildExportBundle", () => {
  it("emits Risk Ready payloads and MCP propose tools without approving anything", () => {
    const bundle = buildExportBundle(engagement, plan, { dryRun: true, organisationId: "org_1" });
    expect(bundle.dryRun).toBe(true);
    expect(bundle.risks).toHaveLength(1);
    expect(bundle.evidence).toHaveLength(1);
    expect(bundle.nonconformities).toHaveLength(1);
    expect(bundle.treatmentPlans).toHaveLength(1);
    expect(bundle.mcpProposals.some((item) => item.tool === "propose_create_risk")).toBe(true);
    expect(bundle.mcpProposals.some((item) => item.tool === "propose_create_evidence")).toBe(true);
    expect(JSON.stringify(bundle)).not.toMatch(/approve/i);
  });

  it("emits a POA&M item per control gap with a scheduled completion date and milestones", () => {
    const bundle = buildExportBundle(engagement, plan, { dryRun: true, organisationId: "org_1" });
    expect(bundle.poamItems).toHaveLength(1);
    const poam = bundle.poamItems[0] as Record<string, unknown>;
    expect(poam.poamId).toBe("POAM-SEN-001");
    expect(poam.nonconformityId).toBe("NC-SEN-001");
    expect(poam.status).toBe("open");
    expect(poam.controlMapping).toBe("A.8.28 / CIS 16.12 / PR.PS-06");
    expect(poam.scheduledCompletionDate).toMatch(/^\d{4}-\d{2}-\d{2}$/); // critical -> 30 days out
    expect(Array.isArray(poam.milestones)).toBe(true);
    expect(bundle.mcpProposals.some((item) => item.tool === "propose_create_poam_item")).toBe(true);
  });
});
