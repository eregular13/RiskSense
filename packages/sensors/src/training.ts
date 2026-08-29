import type { Severity } from "@senseready/schema";
import { SECURITY_AWARENESS } from "./common-controls";
import { buildFinding, parseRecords, statusIn, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

/** Security awareness training / phishing-simulation completion records (LMS, KnowBe4, etc.). */
export function parseTraining(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["users", "records", "results", "completions", "items"],
    headerHints: ["user", "email", "course", "status", "phishing"],
  });

  let users = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const user = get("user", "name", "email", "employee");
    if (!user) continue;
    recognized += 1;
    users += 1;

    const status = get("status", "completion", "completed");
    const phishFailed = statusIn(get("phishing", "phish failed", "clicked", "phish result"), [
      "fail",
      "failed",
      "clicked",
      "yes",
      "true",
    ]);
    const complete = statusIn(status, ["complete", "completed", "passed", "done", "yes"]);

    let severity: Severity | null = null;
    const reasons: string[] = [];
    if (phishFailed) {
      severity = "high";
      reasons.push("failed a phishing simulation");
    }
    if (!complete && status.trim() !== "") {
      severity = severity ?? (statusIn(status, ["overdue", "expired"]) ? "medium" : "low");
      reasons.push(`training is ${status}`);
    }
    if (!severity) continue;

    findings.push(
      buildFinding({
        ctx,
        source: "training",
        severity,
        title: `Awareness gap: ${user}`,
        description: `${user}: ${reasons.join("; ")}. Assign/track completion of role-based security awareness training.`,
        asset: user,
        tags: ["training", "awareness", phishFailed ? "phishing-fail" : ""].filter(Boolean),
        mappedControls: [SECURITY_AWARENESS],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized training export: expected a 'User'/'Email' column.");
  }

  return { findings, summary: { users, outstanding: findings.length } };
}

export const trainingSensor: ReportSensor = {
  id: "training",
  label: "Security awareness training",
  detail:
    "Ingest security-awareness training / phishing-simulation records (CSV or JSON, e.g. KnowBe4, an LMS). Incomplete, overdue, or phishing-failed users become awareness-training gaps.",
  fixture: "lab/fixtures/training/awareness-training.csv",
  parse: parseTraining,
  summaryMessage: (s) => `Security awareness: ${s.outstanding} users outstanding of ${s.users}`,
  cisControls: ["14"],
};
