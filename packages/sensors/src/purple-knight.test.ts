import fs from "node:fs";
import path from "node:path";
import { ingestPurpleKnight, mapPurpleKnightControl, parsePurpleKnight } from "./index";
import type { Engagement } from "@senseready/schema";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../..");
const reportPath = path.join(root, "lab/fixtures/purple-knight/purple-knight-indicators.csv");

function engagement(overrides?: Partial<Engagement>): Engagement {
  return {
    id: "eng_test",
    clientName: "ClearStream Payments Ltd",
    title: "Lab",
    status: "authorized",
    notes: "",
    authorization: {
      authorizedBy: "Reid",
      authorizedAt: "2026-08-23T00:00:00.000Z",
      roeNotes: "Authorized lab assessment.",
      acknowledged: true,
    },
    scope: {
      hosts: [],
      cidrs: [],
      repoPaths: [path.join(root, "lab/fixtures/purple-knight")],
    },
    createdAt: "2026-08-23T00:00:00.000Z",
    updatedAt: "2026-08-23T00:00:00.000Z",
    ...overrides,
  };
}

describe("purple knight ingest", () => {
  it("surfaces only failed indicators and keeps pass/IOC counts in the summary", () => {
    const result = ingestPurpleKnight({ engagement: engagement(), reportPath });
    expect(result.findings).toHaveLength(8);
    expect(result.findings.every((item) => item.source === "purple_knight")).toBe(true);
    expect(result.summary).toMatchObject({
      indicators: 12,
      failed: 8,
      passed: 4,
      iocs: 1,
      forest: "clearstream.lab",
    });
  });

  it("maps Purple Knight severities and parses quoted CSV fields with commas", () => {
    const { findings } = parsePurpleKnight(fs.readFileSync(reportPath, "utf8"), "eng_test", reportPath);
    const byName = (needle: string) => findings.find((item) => item.title.includes(needle));
    expect(byName("Zerologon")?.severity).toBe("critical");
    expect(byName("KRBTGT")?.severity).toBe("high");
    expect(byName("never expire")?.severity).toBe("medium");
    expect(byName("Zerologon")?.description).toContain("allowing DC takeover");
  });

  it("maps categories to controls and routes IOCs to a detection/response control", () => {
    const { findings } = parsePurpleKnight(fs.readFileSync(reportPath, "utf8"), "eng_test", reportPath);
    const kerberos = findings.find((item) => item.title.includes("KRBTGT"));
    expect(kerberos?.mappedControls[0]).toMatchObject({ cis: "CIS 6.7", nist: "PR.AA-02", iso: "A.8.5" });
    const delegation = findings.find((item) => item.title.includes("constrained delegation"));
    expect(delegation?.mappedControls[0]).toMatchObject({ cis: "CIS 6.8", iso: "A.8.2" });
    const ioc = findings.find((item) => item.title.includes("SIDHistory"));
    expect(ioc?.tags).toContain("ioc");
    expect(ioc?.mappedControls[0]).toMatchObject({ nist: "DE.AE-02", title: expect.stringMatching(/compromise detection/i) });
  });

  it("accepts a derived JSON export and infers failure from affected-object counts", () => {
    const json = JSON.stringify({
      indicators: [
        { Category: "Kerberos Security", Indicator: "Kerberoastable accounts", Severity: "High", "Affected Objects": 4 },
        { Category: "Account Security", Indicator: "Clean check", Severity: "Medium", "Affected Objects": 0 },
      ],
    });
    const { findings, summary } = parsePurpleKnight(json, "eng_test", "report.json");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toBe("Kerberoastable accounts");
    expect(summary).toMatchObject({ failed: 1, passed: 1 });
  });

  it("routes unknown categories to the fallback control", () => {
    expect(mapPurpleKnightControl("Some New Category").title).toMatch(/secure configuration baseline/i);
  });

  it("fails loudly when no Indicator column is present", () => {
    expect(() => parsePurpleKnight("Foo,Bar\n1,2\n", "eng_test", "x.csv")).toThrow(/not a recognized/i);
  });

  it("rejects reports outside the allowlisted repo paths", () => {
    expect(() =>
      ingestPurpleKnight({
        engagement: engagement({ scope: { hosts: [], cidrs: [], repoPaths: [path.join(root, "lab/fixtures/openant")] } }),
        reportPath,
      }),
    ).toThrow(/outside the allowlisted/);
  });
});
