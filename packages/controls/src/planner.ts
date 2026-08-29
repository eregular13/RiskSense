import type {
  Finding,
  GrcPlan,
  Likelihood,
  Impact,
  MappedControl,
  PlanControl,
  Severity,
} from "@senseready/schema";
import { CONTROL_CATALOG, FALLBACK_CONTROL, type MappingRule } from "./catalog";

const SEVERITY_RANK: Record<Severity, number> = {
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

const LIKELIHOOD: Record<Severity, Likelihood> = {
  info: "RARE",
  low: "UNLIKELY",
  medium: "POSSIBLE",
  high: "LIKELY",
  critical: "ALMOST_CERTAIN",
};

const IMPACT: Record<Severity, Impact> = {
  info: "NEGLIGIBLE",
  low: "MINOR",
  medium: "MODERATE",
  high: "MAJOR",
  critical: "SEVERE",
};

const LIKELIHOOD_SCORE: Record<Likelihood, number> = {
  RARE: 1,
  UNLIKELY: 2,
  POSSIBLE: 3,
  LIKELY: 4,
  ALMOST_CERTAIN: 5,
};

const IMPACT_SCORE: Record<Impact, number> = {
  NEGLIGIBLE: 1,
  MINOR: 2,
  MODERATE: 3,
  MAJOR: 4,
  SEVERE: 5,
};

function normalizeCwe(value: string): string {
  const upper = value.toUpperCase();
  if (upper.startsWith("CWE-")) return upper;
  if (/^\d+$/.test(upper)) return `CWE-${upper}`;
  return upper;
}

export type Posture = {
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  summary: string;
};

// Per-control "health" in [0,1]. Evidence-only (a covered control with no open
// gap) scores full marks; partials are half; open gaps are scored by severity.
// The overall posture is the MEAN health across mapped control areas, so it is
// normalized by breadth (a few gaps among many controls score higher than many
// gaps) and rewards evidenced controls instead of only penalizing gaps.
const GAP_HEALTH: Record<Severity, number> = {
  critical: 0,
  high: 0.2,
  medium: 0.4,
  low: 0.6,
  info: 0.8,
};

function controlHealth(control: PlanControl): number {
  if (control.status === "evidence-only") return 1;
  if (control.status === "partial") return 0.5;
  return GAP_HEALTH[control.highestSeverity] ?? 0.2;
}

/**
 * Overall security posture (0-100) + letter grade derived from the GRC plan.
 * Score is the mean per-control health across mapped control areas, so it is
 * discriminating across the range (not pinned to 0) and gives credit for
 * evidenced controls. More/worse gaps lower the score monotonically.
 */
export function computePosture(plan: GrcPlan): Posture {
  const controls = plan.controls;
  if (controls.length === 0) {
    return {
      score: 100,
      grade: "A+",
      summary: "No control areas assessed yet — collect findings to generate a posture score.",
    };
  }
  const health = controls.reduce((sum, control) => sum + controlHealth(control), 0);
  const score = Math.max(0, Math.min(100, Math.round((health / controls.length) * 100)));
  const grade: Posture["grade"] =
    score >= 95 ? "A+" : score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
  const summary = `${plan.summary.gapCount} of ${controls.length} mapped control area(s) are open gaps; ${plan.summary.riskCount} risk(s) identified.`;
  return { score, grade, summary };
}

// Include the title so two controls that share a CIS/NIST/ISO triple but mean
// different things (e.g. a SCuBA M365 identity control vs. a Purple Knight
// hybrid-AD one) do not silently merge into one bucket whose displayed
// title/treatment then depends on finding ordering.
function controlKey(control: MappedControl): string {
  return `${control.iso}|${control.cis}|${control.nist}|${control.title}`;
}

export function mapFinding(finding: Finding): MappedControl[] {
  const cwes = new Set(finding.cwe.map(normalizeCwe));
  const tags = new Set(finding.tags.map((tag) => tag.toLowerCase()));
  const matched: MappingRule[] = [];

  for (const rule of CONTROL_CATALOG) {
    if (rule.sources && !rule.sources.includes(finding.source)) continue;
    const cweHit = rule.cwe?.some((cwe) => cwes.has(cwe));
    const tagHit = rule.tags?.some((tag) => tags.has(tag.toLowerCase()));
    if (cweHit || tagHit) matched.push(rule);
  }

  if (finding.source === "openant" && !matched.some((rule) => rule.id === "ssdlc")) {
    const ssdlc = CONTROL_CATALOG.find((rule) => rule.id === "ssdlc");
    if (ssdlc) matched.push(ssdlc);
  }

  const unique = new Map<string, MappedControl>();
  for (const rule of matched) unique.set(controlKey(rule.control), rule.control);
  if (!unique.size) unique.set(controlKey(FALLBACK_CONTROL), FALLBACK_CONTROL);
  return [...unique.values()];
}

export function applyMappings(findings: Finding[]): Finding[] {
  return findings.map((finding) => ({
    ...finding,
    mappedControls: finding.mappedControls.length ? finding.mappedControls : mapFinding(finding),
  }));
}

function highestSeverity(values: Severity[]): Severity {
  return values.reduce((best, current) =>
    SEVERITY_RANK[current] > SEVERITY_RANK[best] ? current : best,
  );
}

export function buildGrcPlan(engagementId: string, findings: Finding[]): GrcPlan {
  const mapped = applyMappings(findings);
  const bySeverity: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const bySource: Record<string, number> = {};
  for (const finding of mapped) {
    bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
    bySource[finding.source] = (bySource[finding.source] ?? 0) + 1;
  }

  const controlBuckets = new Map<
    string,
    { control: MappedControl; findings: Finding[] }
  >();
  for (const finding of mapped) {
    for (const control of finding.mappedControls) {
      const key = controlKey(control);
      const bucket = controlBuckets.get(key) ?? { control, findings: [] };
      bucket.findings.push(finding);
      controlBuckets.set(key, bucket);
    }
  }

  const controls: PlanControl[] = [...controlBuckets.entries()].map(([key, bucket]) => {
    const worst = highestSeverity(bucket.findings.map((item) => item.severity));
    const status =
      worst === "critical" || worst === "high"
        ? "gap"
        : worst === "medium"
          ? "partial"
          : "evidence-only";
    return {
      key,
      cis: bucket.control.cis,
      nist: bucket.control.nist,
      iso: bucket.control.iso,
      title: bucket.control.title,
      status,
      findingCount: bucket.findings.length,
      highestSeverity: worst,
      rationale: bucket.control.rationale,
      treatment: bucket.control.treatment,
    };
  });
  controls.sort((a, b) => SEVERITY_RANK[b.highestSeverity] - SEVERITY_RANK[a.highestSeverity]);

  const risks = controls
    .filter((control) => control.status !== "evidence-only")
    .map((control, index) => {
      const bucket = controlBuckets.get(control.key)!;
      const worst = control.highestSeverity;
      const likelihood = LIKELIHOOD[worst];
      const impact = IMPACT[worst];
      return {
        id: `RSK-SEN-${String(index + 1).padStart(3, "0")}`,
        title: `${control.title} gap`,
        description: `${bucket.findings.length} sensor finding(s) indicate ${control.title.toLowerCase()} is not operating as intended. ${control.rationale}`,
        likelihood,
        impact,
        inherentScore: LIKELIHOOD_SCORE[likelihood] * IMPACT_SCORE[impact],
        relatedFindingIds: bucket.findings.map((item) => item.id),
        mappedControls: [bucket.control],
      };
    });

  const nonconformities = controls
    .filter((control) => control.status === "gap")
    .map((control, index) => {
      const bucket = controlBuckets.get(control.key)!;
      return {
        id: `NC-SEN-${String(index + 1).padStart(3, "0")}`,
        title: `Nonconformity: ${control.iso} ${control.title}`,
        severity: control.highestSeverity,
        control: bucket.control,
        evidence: bucket.findings.map((item) => `${item.source}: ${item.title}`).join("; "),
        findingIds: bucket.findings.map((item) => item.id),
      };
    });

  const evidence = mapped.map((finding, index) => ({
    id: `EVD-SEN-${String(index + 1).padStart(3, "0")}`,
    title: `${finding.source} — ${finding.title}`,
    evidenceType: finding.source === "openant" ? "code-review" : "technical-test",
    sourceSystem: finding.source,
    sourceReference: finding.evidenceRef ?? finding.id,
    collectionMethod: "SenseReady sensor bridge",
    findingIds: [finding.id],
    artifactPath: finding.evidenceRef,
  }));

  const treatments = controls
    .filter((control) => control.status !== "evidence-only")
    .map((control, index) => {
      const bucket = controlBuckets.get(control.key)!;
      return {
        id: `TRT-SEN-${String(index + 1).padStart(3, "0")}`,
        title: `Treat ${control.iso} — ${control.title}`,
        description: control.treatment,
        priority: (control.highestSeverity === "info" ? "low" : control.highestSeverity) as
          | "critical"
          | "high"
          | "medium"
          | "low",
        control: bucket.control,
        actions: [
          {
            title: "Remediate the mapped findings",
            description: control.treatment,
            priority: (control.highestSeverity === "info" ? "low" : control.highestSeverity) as
              | "critical"
              | "high"
              | "medium"
              | "low",
          },
          {
            title: "Attach scan evidence to the control",
            description: `Link ${bucket.findings.length} SenseReady finding(s) as evidence in Risk Ready after human review.`,
            priority: "medium" as const,
          },
        ],
      };
    });

  const gapCount = controls.filter((control) => control.status === "gap").length;
  const narrative = mapped.length
    ? `SenseReady mapped ${mapped.length} finding(s) to ${controls.length} industry-standard control(s). ${gapCount} control(s) are currently gaps (high/critical evidence). Suggested treatments follow CIS Controls v8, NIST CSF 2.0, and ISO/IEC 27001:2022. Nothing is written to Risk Ready until you export a proposal bundle.`
    : "No findings are available yet. Collect sensor data, then generate a GRC plan.";

  return {
    id: `plan_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`,
    engagementId,
    createdAt: new Date().toISOString(),
    summary: {
      findingCount: mapped.length,
      bySeverity,
      bySource,
      controlCount: controls.length,
      gapCount,
      riskCount: risks.length,
    },
    controls,
    risks,
    nonconformities,
    evidence,
    treatments,
    narrative,
  };
}
