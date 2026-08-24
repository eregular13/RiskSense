import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  authorize,
  collectNuclei,
  collectOnion,
  createEngagement,
  exportEngagement,
  generatePlan,
  ingestExternalPayload,
  ingestOpenAntReport,
  ingestReport,
  listEngagements,
  listFindings,
  loadNucleiFixture,
  seedLabEngagement,
  sensorHealth,
  setScope,
} from "@senseready/engine";

process.env.SENSEREADY_DATA_DIR ??= path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../data",
);

function text(data: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }] };
}

// Access control for the agent-facing surface: mutating and network-egress
// tools are disabled unless the operator explicitly enables writes. This keeps
// the MCP server default-safe (read-only) until deliberately configured.
const WRITES_ENABLED =
  process.env.SENSEREADY_MCP_ALLOW_WRITES === "1" || Boolean(process.env.SENSEREADY_API_KEY);

function guarded<Args extends unknown[]>(
  fn: (...args: Args) => Promise<ReturnType<typeof text>>,
): (...args: Args) => Promise<ReturnType<typeof text> & { isError?: boolean }> {
  return async (...args: Args) => {
    if (!WRITES_ENABLED) {
      return {
        ...text({
          error: "MCP write access is disabled.",
          hint: "Set SENSEREADY_MCP_ALLOW_WRITES=1 (or SENSEREADY_API_KEY) to enable engagement, ingest, plan, and export tools.",
        }),
        isError: true,
      };
    }
    return fn(...args);
  };
}

const server = new McpServer({
  name: "senseready",
  version: "0.1.0",
});

server.tool(
  "create_engagement",
  "Create a client assessment. Sensors stay blocked until authorization is acknowledged and scope is set.",
  {
    clientName: z.string(),
    title: z.string(),
    notes: z.string().optional(),
    authorizedBy: z.string().optional(),
    roeNotes: z.string().optional(),
    acknowledged: z.boolean().optional(),
    hosts: z.array(z.string()).optional(),
    cidrs: z.array(z.string()).optional(),
    repoPaths: z.array(z.string()).optional(),
  },
  guarded(async (args) =>
    text(
      createEngagement({
        clientName: args.clientName,
        title: args.title,
        notes: args.notes ?? "",
        authorization: {
          authorizedBy: args.authorizedBy ?? "",
          roeNotes: args.roeNotes ?? "",
          acknowledged: args.acknowledged ?? false,
          authorizedAt: args.acknowledged ? new Date().toISOString() : "",
        },
        scope: {
          hosts: args.hosts ?? [],
          cidrs: args.cidrs ?? [],
          repoPaths: args.repoPaths ?? [],
        },
      }),
    ),
  ),
);

server.tool("list_engagements", "List SenseReady engagements.", async () =>
  text(listEngagements()),
);

server.tool(
  "set_scope",
  "Replace the engagement host/CIDR/repo allowlist. Sensors refuse anything outside this envelope.",
  {
    engagementId: z.string(),
    hosts: z.array(z.string()).default([]),
    cidrs: z.array(z.string()).default([]),
    repoPaths: z.array(z.string()).default([]),
  },
  guarded(async (args) =>
    text(setScope(args.engagementId, { hosts: args.hosts, cidrs: args.cidrs, repoPaths: args.repoPaths })),
  ),
);

server.tool(
  "authorize_engagement",
  "Record rules of engagement and mark the assessment as authorized.",
  {
    engagementId: z.string(),
    authorizedBy: z.string(),
    roeNotes: z.string(),
    acknowledged: z.boolean(),
  },
  guarded(async (args) => text(authorize(args.engagementId, args))),
);

server.tool(
  "sensor_health",
  "Show status for all sensors (Nuclei, Security Onion, OpenAnt, external ingest, and every registered report sensor).",
  async () => text(sensorHealth()),
);

server.tool(
  "run_nuclei",
  "Run Nuclei detection templates against in-scope targets. Refuses out-of-scope hosts.",
  {
    engagementId: z.string(),
    targets: z.array(z.string()).min(1),
    tags: z.array(z.string()).optional(),
  },
  guarded(async (args) => text(await collectNuclei(args))),
);

server.tool(
  "load_nuclei_fixture",
  "Load the bundled Juice Shop Nuclei fixture when the binary is not installed.",
  { engagementId: z.string() },
  guarded(async (args) => text(loadNucleiFixture(args.engagementId))),
);

server.tool(
  "query_security_onion",
  "Query Security Onion events (mock lab API or live Connect API). Read-only.",
  {
    engagementId: z.string(),
    query: z.string().optional(),
  },
  guarded(async (args) => text(await collectOnion(args))),
);

server.tool(
  "ingest_openant",
  "Ingest an OpenAnt report JSON/markdown from an allowlisted path. Does not run OpenAnt verify.",
  {
    engagementId: z.string(),
    reportPath: z.string(),
  },
  guarded(async (args) => text(ingestOpenAntReport(args.engagementId, args.reportPath))),
);

server.tool(
  "ingest_report",
  "Ingest a report from any registered report sensor from an allowlisted path. sensor is one of: scuba (SCuBA M365), scubagoggles (Google Workspace), purple_knight (AD IOEs/IOCs), forest_druid (Tier 0 paths), bloodhound (AD attack paths), prowler (cloud CSPM), vuln_scanner (Nessus/OpenVAS/Qualys), scap (OpenSCAP/CIS-CAT), trivy (containers), sca (OSV dependencies), iac (Checkov/tfsec), secrets (Gitleaks), attestation (CIS self-assessment questionnaire), asset_inventory (enterprise assets), backup (data recovery), edr (endpoint/EDR), netdevice (network device audit), vendor_risk (service providers), training (security awareness), pentest (penetration-test results), attack_surface (external asset discovery via subfinder/amass/httpx), exposed_services (Shodan/Censys), breach_exposure (HaveIBeenPwned). Findings map to CIS/NIST/ISO controls. No live systems are queried.",
  {
    engagementId: z.string(),
    sensor: z.string(),
    reportPath: z.string(),
  },
  guarded(async (args) => text(ingestReport(args.engagementId, args.sensor, args.reportPath))),
);

server.tool(
  "ingest_scanner_json",
  "Ingest external scanner JSON (Nuclei JSONL or { tool, findings }). No live pentest tools are invoked.",
  {
    engagementId: z.string(),
    payload: z.unknown(),
  },
  guarded(async (args) =>
    text(ingestExternalPayload({ engagementId: args.engagementId, payload: args.payload })),
  ),
);

server.tool(
  "list_findings",
  "List normalized findings for an engagement.",
  { engagementId: z.string() },
  async (args) => text(listFindings(args.engagementId)),
);

server.tool(
  "generate_grc_plan",
  "Map current findings to CIS, NIST CSF, and ISO 27001 controls and draft risks, evidence, and treatments.",
  { engagementId: z.string() },
  guarded(async (args) => text(generatePlan(args.engagementId))),
);

server.tool(
  "export_riskready",
  "Build a Risk Ready proposal bundle. dryRun defaults to true and performs no writes.",
  {
    engagementId: z.string(),
    dryRun: z.boolean().default(true),
  },
  guarded(async (args) => text(await exportEngagement(args.engagementId, args.dryRun))),
);

server.tool(
  "seed_lab_engagement",
  "Create or return the ClearStream Juice Shop lab engagement with fixture scope.",
  guarded(async () => text(seedLabEngagement())),
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
