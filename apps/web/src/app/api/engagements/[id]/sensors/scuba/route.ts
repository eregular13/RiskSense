import { ingestScubaReport } from "@senseready/engine";
import { reportIngestRoute } from "@/lib/sensor-ingest";

export const POST = reportIngestRoute(ingestScubaReport, "lab/fixtures/scuba/ScubaResults.json");
