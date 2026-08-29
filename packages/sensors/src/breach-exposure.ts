import type { Severity } from "@senseready/schema";
import { CREDENTIAL_EXPOSURE } from "./common-controls";
import {
  buildFinding,
  hostInScope,
  parseRecords,
  type IngestContext,
  type IngestResult,
  type ReportSensor,
} from "./ingest";
import { fieldGetter, stripBom } from "./util";

type BreachRow = { account: string; breach: string; dataClasses: string; breachDate: string };

/**
 * Breach/credential-exposure discovery (passive OSINT): ingest a
 * HaveIBeenPwned-style export of organizational accounts found in public
 * third-party breaches. Accepts HIBP JSON (array of breach objects per account,
 * an account-keyed map, or a per-account wrapper), JSONL, or a CSV. Exposed
 * credentials map to compromised-credential monitoring, scoped to the
 * engagement's authorized email domains. Passive; breach data requires client
 * authorization and legal handling.
 */
export function parseBreachExposure(raw: string, ctx: IngestContext): IngestResult {
  const trimmed = stripBom(raw.trim());
  const rows = trimmed.startsWith("{") || trimmed.startsWith("[") ? normalizeJson(trimmed) : normalizeCsv(raw);

  let accounts = 0;
  let recognized = 0;
  const findings = [];

  for (const row of rows) {
    if (!row.account) continue;
    recognized += 1;
    const domain = row.account.includes("@") ? row.account.split("@")[1]! : row.account;
    if (!hostInScope(domain, ctx)) continue;
    accounts += 1;

    // Exact "Passwords"/"Historical passwords" token — independent of a separate
    // "Password hints" class (so a breach exposing both is still high).
    const classes = row.dataClasses.split(/[,;]+/).map((c) => c.trim().toLowerCase());
    const passwordsExposed = classes.some((c) => c === "passwords" || c === "password" || c === "historical passwords");
    const severity: Severity = passwordsExposed ? "high" : "medium";

    findings.push(
      buildFinding({
        ctx,
        source: "breach_exposure",
        severity,
        title: `Breached credential: ${row.account}${row.breach ? ` (${row.breach})` : ""}`,
        description:
          `Account "${row.account}" appears in the ${row.breach || "a third-party"} breach${row.breachDate ? ` (${row.breachDate})` : ""}.` +
          (row.dataClasses ? ` Exposed data: ${row.dataClasses}.` : "") +
          (passwordsExposed ? " Passwords were exposed — force a reset and block reuse." : " Review and monitor the account."),
        asset: row.account,
        tags: ["breach", "osint", "credential-exposure", passwordsExposed ? "passwords" : ""].filter(Boolean),
        mappedControls: [CREDENTIAL_EXPOSURE],
        raw: row,
      }),
    );
  }

  if (rows.length > 0 && recognized === 0) {
    throw new Error("Not a recognized breach export: expected accounts with breach/data-class information.");
  }

  return { findings, summary: { accounts, exposed: findings.length } };
}

function normalizeCsv(raw: string): BreachRow[] {
  return parseRecords(raw, {
    jsonKeys: [],
    headerHints: ["email", "account", "breach", "dataclasses", "data classes"],
  }).map((record) => {
    const get = fieldGetter(record);
    return {
      account: get("email", "account", "username", "address", "user"),
      breach: get("breach", "breach name", "name", "source", "site", "title"),
      dataClasses: get("dataclasses", "data classes", "data", "compromised data", "leaked data"),
      breachDate: get("breachdate", "breach date", "date"),
    };
  });
}

function normalizeJson(text: string): BreachRow[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .flatMap((l) => {
        try {
          return [JSON.parse(l)];
        } catch {
          return [];
        }
      });
    parsed = lines;
  }

  const out: BreachRow[] = [];
  const pushBreach = (account: string, breach: Record<string, unknown>) => {
    out.push({
      account,
      breach: String(breach.Name ?? breach.name ?? breach.Title ?? breach.title ?? ""),
      dataClasses: joinClasses(breach.DataClasses ?? breach.dataclasses ?? breach.data ?? ""),
      breachDate: String(breach.BreachDate ?? breach.breachdate ?? breach.date ?? ""),
    });
  };
  const expand = (account: string, value: unknown) => {
    if (Array.isArray(value)) {
      for (const b of value) if (b && typeof b === "object") pushBreach(account, b as Record<string, unknown>);
    }
  };

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (!item || typeof item !== "object") continue;
      const obj = item as Record<string, unknown>;
      const account = String(obj.account ?? obj.email ?? obj.username ?? "");
      if (Array.isArray(obj.breaches)) {
        expand(account, obj.breaches);
      } else if (account) {
        // Flat record: an enriched breach row that carries the account.
        pushBreach(account, obj);
      }
      // A bare breach object with no account cannot be attributed -> skipped.
    }
  } else if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.breaches)) {
      expand(String(obj.account ?? obj.email ?? ""), obj.breaches);
    } else {
      // Account-keyed map: { "user@x": [ {Name, DataClasses...} ] }
      for (const [account, value] of Object.entries(obj)) expand(account, value);
    }
  }
  return out;
}

function joinClasses(value: unknown): string {
  if (Array.isArray(value)) return value.map((v) => String(v)).join(", ");
  return String(value ?? "");
}

export const breachExposureSensor: ReportSensor = {
  id: "breach_exposure",
  label: "Breach & credential exposure (HIBP)",
  detail:
    "Ingest-only. Import a HaveIBeenPwned breach export (JSON array/map, JSONL, or CSV) for the engagement's authorized email domains. Exposed organizational credentials become compromised-credential findings. Passive public-source data; use only with client authorization and legal review.",
  fixture: "lab/fixtures/breach-exposure/breach-exposure.csv",
  parse: parseBreachExposure,
  summaryMessage: (s) => `Breach exposure: ${s.exposed} exposed credentials across ${s.accounts} accounts`,
  cisControls: ["5"],
};
