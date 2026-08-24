import { ingestForestDruidReport } from "@senseready/engine";
import { reportIngestRoute } from "@/lib/sensor-ingest";

export const POST = reportIngestRoute(
  ingestForestDruidReport,
  "lab/fixtures/forest-druid/forest-druid-tier0-paths.csv",
);
