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
  ingestForestDruidReport,
  ingestOpenAntReport,
  ingestPurpleKnightReport,
  ingestScubaReport,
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
  async (args) =>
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
  async (args) =>
    text(setScope(args.engagementId, { hosts: args.hosts, cidrs: args.cidrs, repoPaths: args.repoPaths })),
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
  async (args) => text(authorize(args.engagementId, args)),
);

server.tool(
  "sensor_health",
  "Show Nuclei, Security Onion, OpenAnt, external ingest, CISA SCuBA, Purple Knight, and Forest Druid status.",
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
  async (args) => text(await collectNuclei(args)),
);

server.tool(
  "load_nuclei_fixture",
  "Load the bundled Juice Shop Nuclei fixture when the binary is not installed.",
  { engagementId: z.string() },
  async (args) => text(loadNucleiFixture(args.engagementId)),
);

server.tool(
  "query_security_onion",
  "Query Security Onion events (mock lab API or live Connect API). Read-only.",
  {
    engagementId: z.string(),
    query: z.string().optional(),
  },
  async (args) => text(await collectOnion(args)),
);

server.tool(
  "ingest_openant",
  "Ingest an OpenAnt report JSON/markdown from an allowlisted path. Does not run OpenAnt verify.",
  {
    engagementId: z.string(),
    reportPath: z.string(),
  },
  async (args) => text(ingestOpenAntReport(args.engagementId, args.reportPath)),
);

server.tool(
  "ingest_scuba",
  "Ingest a CISA SCuBA ScubaGear (M365) ScubaResults.json from an allowlisted path. Failing SHALL/SHOULD policies become control gaps. No live tenant assessment is run.",
  {
    engagementId: z.string(),
    reportPath: z.string(),
  },
  async (args) => text(ingestScubaReport(args.engagementId, args.reportPath)),
);

server.tool(
  "ingest_purple_knight",
  "Ingest a Semperis Purple Knight indicator export (CSV checklist or JSON) from an allowlisted path. Failed Active Directory / Entra ID indicators of exposure and compromise become control gaps. No live directory is queried.",
  {
    engagementId: z.string(),
    reportPath: z.string(),
  },
  async (args) => text(ingestPurpleKnightReport(args.engagementId, args.reportPath)),
);

server.tool(
  "ingest_forest_druid",
  "Ingest a Semperis Forest Druid Tier 0 attack-path export (CSV or JSON) from an allowlisted path. Non-Tier 0 principals with privilege-escalation paths into Tier 0 become control gaps. No live directory is queried.",
  {
    engagementId: z.string(),
    reportPath: z.string(),
  },
  async (args) => text(ingestForestDruidReport(args.engagementId, args.reportPath)),
);

server.tool(
  "ingest_scanner_json",
  "Ingest external scanner JSON (Nuclei JSONL or { tool, findings }). No live pentest tools are invoked.",
  {
    engagementId: z.string(),
    payload: z.unknown(),
  },
  async (args) =>
    text(ingestExternalPayload({ engagementId: args.engagementId, payload: args.payload })),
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
  async (args) => text(generatePlan(args.engagementId)),
);

server.tool(
  "export_riskready",
  "Build a Risk Ready proposal bundle. dryRun defaults to true and performs no writes.",
  {
    engagementId: z.string(),
    dryRun: z.boolean().default(true),
  },
  async (args) => text(await exportEngagement(args.engagementId, args.dryRun)),
);

server.tool(
  "seed_lab_engagement",
  "Create or return the ClearStream Juice Shop lab engagement with fixture scope.",
  async () => text(seedLabEngagement()),
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
