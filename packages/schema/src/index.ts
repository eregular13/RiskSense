import { z } from "zod";

export const SeveritySchema = z.enum(["critical", "high", "medium", "low", "info"]);
export type Severity = z.infer<typeof SeveritySchema>;

// Finding sources are open-ended: any assessment tool / system type can be an
// ingest sensor. This list is for reference/UI only and is not enforced, so the
// platform can assess an arbitrary client environment without a schema change.
export const KNOWN_FINDING_SOURCES = [
  "nuclei",
  "security_onion",
  "openant",
  "external",
  "scuba",
  "purple_knight",
  "forest_druid",
  "prowler",
  "vuln_scanner",
  "scap",
  "trivy",
  "sca",
  "iac",
  "secrets",
  "scubagoggles",
  "bloodhound",
] as const;
export const FindingSourceSchema = z.string().min(1);
export type FindingSource = string;

export const EngagementStatusSchema = z.enum([
  "draft",
  "authorized",
  "collecting",
  "ready",
  "exported",
]);
export type EngagementStatus = z.infer<typeof EngagementStatusSchema>;

export const ScopeSchema = z.object({
  hosts: z.array(z.string()).default([]),
  cidrs: z.array(z.string()).default([]),
  repoPaths: z.array(z.string()).default([]),
});
export type Scope = z.infer<typeof ScopeSchema>;

export const AuthorizationSchema = z.object({
  authorizedBy: z.string().default(""),
  authorizedAt: z.string().default(""),
  roeNotes: z.string().default(""),
  acknowledged: z.boolean().default(false),
});
export type Authorization = z.infer<typeof AuthorizationSchema>;

export const CreateEngagementSchema = z.object({
  clientName: z.string().min(1, "Client name is required"),
  title: z.string().min(1, "Engagement title is required"),
  notes: z.string().optional().default(""),
  authorization: AuthorizationSchema.optional(),
  scope: ScopeSchema.optional(),
});
export type CreateEngagement = z.infer<typeof CreateEngagementSchema>;

export const EngagementSchema = z.object({
  id: z.string(),
  clientName: z.string(),
  title: z.string(),
  status: EngagementStatusSchema,
  notes: z.string().default(""),
  authorization: AuthorizationSchema,
  scope: ScopeSchema,
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type Engagement = z.infer<typeof EngagementSchema>;

export const MappedControlSchema = z.object({
  cis: z.string(),
  nist: z.string(),
  iso: z.string(),
  title: z.string(),
  rationale: z.string(),
  treatment: z.string(),
});
export type MappedControl = z.infer<typeof MappedControlSchema>;

export const FindingSchema = z.object({
  id: z.string(),
  engagementId: z.string(),
  source: FindingSourceSchema,
  severity: SeveritySchema,
  title: z.string(),
  description: z.string(),
  asset: z.string(),
  cwe: z.array(z.string()).default([]),
  cve: z.array(z.string()).default([]),
  tags: z.array(z.string()).default([]),
  evidenceRef: z.string().nullable().default(null),
  observedAt: z.string(),
  raw: z.unknown().optional(),
  mappedControls: z.array(MappedControlSchema).default([]),
  createdAt: z.string(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const LikelihoodSchema = z.enum([
  "RARE",
  "UNLIKELY",
  "POSSIBLE",
  "LIKELY",
  "ALMOST_CERTAIN",
]);
export type Likelihood = z.infer<typeof LikelihoodSchema>;

export const ImpactSchema = z.enum([
  "NEGLIGIBLE",
  "MINOR",
  "MODERATE",
  "MAJOR",
  "SEVERE",
]);
export type Impact = z.infer<typeof ImpactSchema>;

export const PlanRiskSchema = z.object({
  id: z.string(),
  title: z.string(),
  description: z.string(),
  likelihood: LikelihoodSchema,
  impact: ImpactSchema,
  inherentScore: z.number(),
  relatedFindingIds: z.array(z.string()),
  mappedControls: z.array(MappedControlSchema),
});
export type PlanRisk = z.infer<typeof PlanRiskSchema>;

export const PlanNonconformitySchema = z.object({
  id: z.string(),
  title: z.string(),
  severity: SeveritySchema,
  control: MappedControlSchema,
  evidence: z.string(),
  findingIds: z.array(z.string()),
});
export type PlanNonconformity = z.infer<typeof PlanNonconformitySchema>;

export const PlanEvidenceSchema = z.object({
  id: z.string(),
  title: z.string(),
  evidenceType: z.string(),
  sourceSystem: z.string(),
  sourceReference: z.string(),
  collectionMethod: z.string(),
  findingIds: z.array(z.string()),
  artifactPath: z.string().nullable(),
});
export type PlanEvidence = z.infer<typeof PlanEvidenceSchema>;

export const PlanTreatmentActionSchema = z.object({
  title: z.string(),
  description: z.string(),
  priority: z.enum(["critical", "high", "medium", "low"]),
});
export type PlanTreatmentAction = z.infer<typeof PlanTreatmentActionSchema>;

export const PlanTreatmentSchema = z.object({
  id: z.string(),
  title: z.string(),
  description: z.string(),
  priority: z.enum(["critical", "high", "medium", "low"]),
  control: MappedControlSchema,
  actions: z.array(PlanTreatmentActionSchema),
});
export type PlanTreatment = z.infer<typeof PlanTreatmentSchema>;

export const PlanControlStatusSchema = z.enum(["gap", "partial", "evidence-only"]);
export type PlanControlStatus = z.infer<typeof PlanControlStatusSchema>;

export const PlanControlSchema = z.object({
  key: z.string(),
  cis: z.string(),
  nist: z.string(),
  iso: z.string(),
  title: z.string(),
  status: PlanControlStatusSchema,
  findingCount: z.number(),
  highestSeverity: SeveritySchema,
  rationale: z.string(),
  treatment: z.string(),
});
export type PlanControl = z.infer<typeof PlanControlSchema>;

export const GrcPlanSchema = z.object({
  id: z.string(),
  engagementId: z.string(),
  createdAt: z.string(),
  summary: z.object({
    findingCount: z.number(),
    bySeverity: z.record(z.string(), z.number()),
    bySource: z.record(z.string(), z.number()),
    controlCount: z.number(),
    gapCount: z.number(),
    riskCount: z.number(),
  }),
  controls: z.array(PlanControlSchema),
  risks: z.array(PlanRiskSchema),
  nonconformities: z.array(PlanNonconformitySchema),
  evidence: z.array(PlanEvidenceSchema),
  treatments: z.array(PlanTreatmentSchema),
  narrative: z.string(),
});
export type GrcPlan = z.infer<typeof GrcPlanSchema>;

export const SensorHealthSchema = z.object({
  id: z.string().min(1),
  label: z.string(),
  status: z.enum(["ready", "mock", "missing", "misconfigured", "error"]),
  detail: z.string(),
});
export type SensorHealth = z.infer<typeof SensorHealthSchema>;

export const SensorRunSchema = z.object({
  id: z.string(),
  engagementId: z.string(),
  sensor: z.string(),
  status: z.enum(["running", "succeeded", "failed", "blocked"]),
  message: z.string().nullable(),
  findingCount: z.number(),
  startedAt: z.string(),
  finishedAt: z.string().nullable(),
  artifactPath: z.string().nullable(),
});
export type SensorRun = z.infer<typeof SensorRunSchema>;

export const ExportBundleSchema = z.object({
  generatedAt: z.string(),
  dryRun: z.boolean(),
  engagement: z.object({
    id: z.string(),
    clientName: z.string(),
    title: z.string(),
  }),
  organisationId: z.string().nullable(),
  evidence: z.array(z.unknown()),
  risks: z.array(z.unknown()),
  nonconformities: z.array(z.unknown()),
  treatmentPlans: z.array(z.unknown()),
  poamItems: z.array(z.unknown()),
  mcpProposals: z.array(
    z.object({
      tool: z.string(),
      arguments: z.record(z.string(), z.unknown()),
    }),
  ),
});
export type ExportBundle = z.infer<typeof ExportBundleSchema>;

export class ScopeError extends Error {
  readonly code = "OUT_OF_SCOPE";
  constructor(message: string) {
    super(message);
    this.name = "ScopeError";
  }
}

export class AuthorizationError extends Error {
  readonly code = "NOT_AUTHORIZED";
  constructor(message: string) {
    super(message);
    this.name = "AuthorizationError";
  }
}
