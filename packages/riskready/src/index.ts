import type { Engagement, ExportBundle, GrcPlan } from "@senseready/schema";

export type RiskReadyConfig = {
  baseUrl: string | null;
  apiKey: string | null;
  organisationId: string | null;
};

export function riskReadyConfig(): RiskReadyConfig {
  return {
    baseUrl: process.env.RISKREADY_BASE_URL?.replace(/\/$/, "") || null,
    apiKey: process.env.RISKREADY_API_KEY || null,
    organisationId: process.env.RISKREADY_ORGANISATION_ID || null,
  };
}

const REMEDIATION_DAYS: Record<string, number> = {
  critical: 30,
  high: 60,
  medium: 90,
  low: 180,
  info: 180,
};

function addDays(iso: string, days: number): string {
  const date = new Date(iso);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

type ControlKey = { cis: string; nist: string; iso: string; title: string };
function sameControl(a: ControlKey, b: ControlKey): boolean {
  return a.cis === b.cis && a.nist === b.nist && a.iso === b.iso && a.title === b.title;
}

export function buildExportBundle(
  engagement: Engagement,
  plan: GrcPlan,
  options?: { dryRun?: boolean; organisationId?: string | null },
): ExportBundle {
  const organisationId = options?.organisationId ?? riskReadyConfig().organisationId;
  const generatedAt = new Date().toISOString();
  const evidence = plan.evidence.map((item) => ({
    evidenceRef: item.id,
    title: item.title,
    evidenceType: item.evidenceType,
    classification: "internal",
    category: "technical",
    sourceType: "system",
    sourceSystem: item.sourceSystem,
    sourceReference: item.sourceReference,
    collectionMethod: item.collectionMethod,
    status: "draft",
    tags: ["senseready", item.sourceSystem],
    organisationId,
  }));

  const risks = plan.risks.map((risk) => ({
    riskId: risk.id,
    title: risk.title,
    description: risk.description,
    tier: risk.inherentScore >= 16 ? "1" : risk.inherentScore >= 9 ? "2" : "3",
    framework: "ISO27001",
    status: "open",
    source: "SenseReady assessment",
    priority: risk.inherentScore >= 16 ? "critical" : risk.inherentScore >= 9 ? "high" : "medium",
    notes: `Likelihood ${risk.likelihood}, impact ${risk.impact}, inherent score ${risk.inherentScore}. Findings: ${risk.relatedFindingIds.join(", ")}`,
    organisationId,
  }));

  const nonconformities = plan.nonconformities.map((item) => ({
    title: item.title,
    description: item.evidence,
    source: "technical-assessment",
    severity: item.severity,
    status: "open",
    notes: `${item.control.iso} / ${item.control.cis} / ${item.control.nist}`,
    organisationId,
  }));

  const treatmentPlans = plan.treatments.map((item) => ({
    treatmentId: item.id,
    title: item.title,
    description: item.description,
    treatmentType: "mitigate",
    priority: item.priority,
    status: "draft",
    notes: item.control.iso,
    actions: item.actions,
    organisationId,
  }));

  // POA&M: one Plan of Action & Milestones item per open control gap — gaps
  // (high/critical) and partials (medium), not just nonconformities — each with
  // a severity-driven completion date, milestones, and its nonconformity id.
  const openControls = plan.controls.filter((control) => control.status !== "evidence-only");
  const poamItems = openControls.map((control, index) => {
    const nc = plan.nonconformities.find((item) => sameControl(item.control, control));
    const risk = plan.risks.find((item) => item.mappedControls[0] && sameControl(item.mappedControls[0], control));
    const findingIds = nc?.findingIds ?? risk?.relatedFindingIds ?? [];
    const due = addDays(generatedAt, REMEDIATION_DAYS[control.highestSeverity] ?? 90);
    return {
      poamId: `POAM-SEN-${String(index + 1).padStart(3, "0")}`,
      nonconformityId: nc?.id ?? null,
      weakness: control.title,
      weaknessDescription:
        nc?.evidence ??
        `${control.findingCount} finding(s) indicate ${control.title.toLowerCase()} is not operating as intended.`,
      sourceOfWeakness: "SenseReady sensor assessment",
      controlMapping: `${control.iso} / ${control.cis} / ${control.nist}`,
      severity: control.highestSeverity,
      recommendedRemediation: control.treatment,
      responsibleParty: "Unassigned",
      status: "open",
      identifiedAt: generatedAt.slice(0, 10),
      scheduledCompletionDate: due,
      milestones: [
        { description: `Remediate: ${control.treatment}`, targetDate: due },
        { description: "Re-run the sensor and validate closure", targetDate: addDays(due, 14) },
      ],
      findingIds,
      organisationId,
    };
  });

  const mcpProposals: ExportBundle["mcpProposals"] = [
    ...risks.map((risk) => ({
      tool: "propose_create_risk",
      arguments: {
        riskId: risk.riskId,
        title: risk.title,
        description: risk.description,
        tier: risk.tier,
        framework: risk.framework,
        status: risk.status,
        source: risk.source,
        priority: risk.priority,
        notes: risk.notes,
      },
    })),
    ...evidence.map((item) => ({
      tool: "propose_create_evidence",
      arguments: {
        evidenceRef: item.evidenceRef,
        title: item.title,
        evidenceType: item.evidenceType,
        classification: item.classification,
        category: item.category,
        status: item.status,
        tags: JSON.stringify(item.tags),
        sourceType: item.sourceType,
        sourceSystem: item.sourceSystem,
        sourceReference: item.sourceReference,
        collectionMethod: item.collectionMethod,
      },
    })),
    ...treatmentPlans.map((item) => ({
      tool: "propose_create_treatment_plan",
      arguments: {
        treatmentId: item.treatmentId,
        title: item.title,
        description: item.description,
        treatmentType: item.treatmentType,
        priority: item.priority,
        status: item.status,
        notes: item.notes,
      },
    })),
    ...poamItems.map((item) => ({
      tool: "propose_create_poam_item",
      arguments: {
        poamId: item.poamId,
        nonconformityId: item.nonconformityId,
        weakness: item.weakness,
        weaknessDescription: item.weaknessDescription,
        controlMapping: item.controlMapping,
        severity: item.severity,
        recommendedRemediation: item.recommendedRemediation,
        responsibleParty: item.responsibleParty,
        status: item.status,
        scheduledCompletionDate: item.scheduledCompletionDate,
      },
    })),
  ];

  return {
    generatedAt,
    dryRun: options?.dryRun ?? true,
    engagement: {
      id: engagement.id,
      clientName: engagement.clientName,
      title: engagement.title,
    },
    organisationId,
    evidence,
    risks,
    nonconformities,
    treatmentPlans,
    poamItems,
    mcpProposals,
  };
}

export async function postBundle(bundle: ExportBundle): Promise<{
  ok: boolean;
  results: Array<{ collection: string; status: number; body: unknown }>;
}> {
  const cfg = riskReadyConfig();
  if (!cfg.baseUrl) {
    throw new Error("RISKREADY_BASE_URL is not set.");
  }
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-SenseReady-Proposal": "true",
  };
  if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

  const jobs: Array<{ collection: string; path: string; items: unknown[] }> = [
    { collection: "evidence", path: "/api/evidence", items: bundle.evidence },
    { collection: "risks", path: "/api/risks", items: bundle.risks },
    { collection: "nonconformities", path: "/api/nonconformities", items: bundle.nonconformities },
    {
      collection: "treatmentPlans",
      path: "/api/risks/treatment-plans",
      items: bundle.treatmentPlans,
    },
    { collection: "poamItems", path: "/api/risks/poam-items", items: bundle.poamItems },
  ];

  const results: Array<{ collection: string; status: number; body: unknown }> = [];
  for (const job of jobs) {
    for (const item of job.items) {
      const response = await fetch(`${cfg.baseUrl}${job.path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(item),
      });
      let body: unknown = null;
      try {
        body = await response.json();
      } catch {
        body = await response.text();
      }
      results.push({ collection: job.collection, status: response.status, body });
    }
  }
  return { ok: results.every((result) => result.status >= 200 && result.status < 300), results };
}

export async function exportPlan(options: {
  engagement: Engagement;
  plan: GrcPlan;
  dryRun: boolean;
}): Promise<{ bundle: ExportBundle; posted: boolean; results: unknown }> {
  const bundle = buildExportBundle(options.engagement, options.plan, { dryRun: options.dryRun });
  if (options.dryRun) {
    return { bundle, posted: false, results: { message: "Dry-run. No Risk Ready writes were attempted." } };
  }
  const posted = await postBundle(bundle);
  return { bundle: { ...bundle, dryRun: false }, posted: posted.ok, results: posted.results };
}
