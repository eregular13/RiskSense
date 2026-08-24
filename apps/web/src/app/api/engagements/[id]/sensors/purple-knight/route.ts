import { ingestPurpleKnightReport } from "@senseready/engine";
import { reportIngestRoute } from "@/lib/sensor-ingest";

export const POST = reportIngestRoute(
  ingestPurpleKnightReport,
  "lab/fixtures/purple-knight/purple-knight-indicators.csv",
);
