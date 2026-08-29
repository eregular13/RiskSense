import fs from "node:fs";
import path from "node:path";
import { ingestScuba, mapScubaControl, parseScubaResults } from "./index";
import type { Engagement } from "@senseready/schema";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../..");
const reportPath = path.join(root, "lab/fixtures/scuba/ScubaResults.json");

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
      repoPaths: [path.join(root, "lab/fixtures/scuba")],
    },
    createdAt: "2026-08-23T00:00:00.000Z",
    updatedAt: "2026-08-23T00:00:00.000Z",
    ...overrides,
  };
}

describe("scuba ingest", () => {
  it("surfaces only failing and warning policies, keeping pass counts in the summary", () => {
    const result = ingestScuba({ engagement: engagement(), reportPath });
    expect(result.findings).toHaveLength(7);
    expect(result.findings.every((item) => item.source === "scuba")).toBe(true);
    expect(result.summary).toMatchObject({
      policies: 12,
      failures: 6,
      warnings: 1,
      passes: 5,
    });
    expect(result.summary.tenant).toBe("ClearStream Payments (M365)");
  });

  it("maps SHALL/SHOULD/Warning criticality to severity", () => {
    const { findings } = parseScubaResults(fs.readFileSync(reportPath, "utf8"), "eng_test", reportPath);
    const byId = (id: string) => findings.find((item) => item.title.startsWith(id));
    expect(byId("MS.AAD.1.1v1")?.severity).toBe("high"); // Fail + Shall
    expect(byId("MS.AAD.3.3v1")?.severity).toBe("medium"); // Fail + Should
    expect(byId("MS.EXO.13.1v1")?.severity).toBe("low"); // Warning
  });

  it("attaches precise CIS/NIST/ISO controls per baseline product", () => {
    const { findings } = parseScubaResults(fs.readFileSync(reportPath, "utf8"), "eng_test", reportPath);
    const aad = findings.find((item) => item.title.startsWith("MS.AAD.1.1v1"));
    expect(aad?.mappedControls[0]).toMatchObject({ cis: "CIS 6.5", nist: "PR.AA-03", iso: "A.8.5" });
    const exo = findings.find((item) => item.title.startsWith("MS.EXO.4.2v1"));
    expect(exo?.mappedControls[0]?.title).toMatch(/Email authentication/);
    expect(mapScubaControl("UNKNOWNPRODUCT").title).toMatch(/secure configuration baseline/i);
  });

  it("strips HTML annotations out of policy details", () => {
    const { findings } = parseScubaResults(fs.readFileSync(reportPath, "utf8"), "eng_test", reportPath);
    const dmarc = findings.find((item) => item.title.startsWith("MS.EXO.4.2v1"));
    expect(dmarc?.description).not.toContain("<span");
    expect(dmarc?.description).toContain("p=none");
  });

  it("tolerates a UTF-8 BOM (ScubaGear runs under PowerShell)", () => {
    const raw = "\uFEFF" + fs.readFileSync(reportPath, "utf8");
    const { findings } = parseScubaResults(raw, "eng_test", reportPath);
    expect(findings).toHaveLength(7);
  });

  it("fails loudly on JSON that is not a ScubaResults document", () => {
    expect(() => parseScubaResults('{"foo":"bar"}', "eng_test", "x.json")).toThrow(/not a recognized/i);
  });

  it("rejects reports outside the allowlisted repo paths", () => {
    expect(() =>
      ingestScuba({
        engagement: engagement({ scope: { hosts: [], cidrs: [], repoPaths: [path.join(root, "lab/fixtures/openant")] } }),
        reportPath,
      }),
    ).toThrow(/outside the allowlisted/);
  });
});
