import type { Severity } from "@senseready/schema";
import { CREDENTIAL_EXPOSURE } from "./common-controls";
import { buildFinding, parseRecords, type IngestResult, type ReportSensor } from "./ingest";
import { fieldGetter } from "./util";

/**
 * Breach/credential-exposure discovery (passive OSINT): ingest a
 * HaveIBeenPwned-style export of organizational accounts found in public
 * third-party breaches. Exposed credentials map to compromised-credential
 * monitoring. Passive — queries public breach data about authorized domains,
 * not the client's systems. (Breach/dark-web data has legal handling
 * requirements; use only with client authorization.)
 */
export function parseBreachExposure(raw: string, ctx: { engagementId: string; artifactPath: string }): IngestResult {
  const rows = parseRecords(raw, {
    jsonKeys: ["accounts", "breaches", "results", "exposures", "items"],
    headerHints: ["email", "account", "breach", "dataclasses", "data classes"],
  });

  let accounts = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    const get = fieldGetter(row);
    const account = get("email", "account", "username", "address", "user");
    if (!account) continue;
    recognized += 1;
    accounts += 1;

    const breach = get("breach", "breach name", "name", "source", "site", "title");
    const dataClasses = get("dataclasses", "data classes", "data", "compromised data", "leaked data");
    const breachDate = get("breachdate", "breach date", "date");
    // Passwords exposed = high; "password hints" or non-credential data = medium.
    const passwordsExposed = /passwords?\b/i.test(dataClasses) && !/hint/i.test(dataClasses);
    const severity: Severity = passwordsExposed ? "high" : "medium";

    findings.push(
      buildFinding({
        ctx,
        source: "breach_exposure",
        severity,
        title: `Breached credential: ${account}${breach ? ` (${breach})` : ""}`,
        description:
          `Account "${account}" appears in the ${breach || "a third-party"} breach${breachDate ? ` (${breachDate})` : ""}.` +
          (dataClasses ? ` Exposed data: ${dataClasses}.` : "") +
          (passwordsExposed ? " Passwords were exposed — force a reset and block reuse." : " Review and monitor the account."),
        asset: account,
        tags: ["breach", "osint", "credential-exposure", passwordsExposed ? "passwords" : ""].filter(Boolean),
        mappedControls: [CREDENTIAL_EXPOSURE],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized breach export: expected an 'Email'/'Account' column.");
  }

  return { findings, summary: { accounts, exposed: findings.length } };
}

export const breachExposureSensor: ReportSensor = {
  id: "breach_exposure",
  label: "Breach & credential exposure (HIBP)",
  detail:
    "Ingest-only. Import a HaveIBeenPwned-style breach export for the engagement's authorized domains. Exposed organizational credentials become compromised-credential findings. Passive public-source data; use only with client authorization.",
  fixture: "lab/fixtures/breach-exposure/breach-exposure.csv",
  parse: parseBreachExposure,
  summaryMessage: (s) => `Breach exposure: ${s.exposed} exposed credentials across ${s.accounts} accounts`,
  cisControls: ["5"],
};
