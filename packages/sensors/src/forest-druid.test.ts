import fs from "node:fs";
import path from "node:path";
import { ingestForestDruid, mapForestDruidControl, parseForestDruid } from "./index";
import type { Engagement } from "@senseready/schema";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../..");
const reportPath = path.join(root, "lab/fixtures/forest-druid/forest-druid-tier0-paths.csv");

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
      repoPaths: [path.join(root, "lab/fixtures/forest-druid")],
    },
    createdAt: "2026-08-23T00:00:00.000Z",
    updatedAt: "2026-08-23T00:00:00.000Z",
    ...overrides,
  };
}

describe("forest druid ingest", () => {
  it("surfaces risky Tier 0 paths and excludes approved (legitimate Tier 0) relationships", () => {
    const result = ingestForestDruid({ engagement: engagement(), reportPath });
    expect(result.findings).toHaveLength(7);
    expect(result.findings.every((item) => item.source === "forest_druid")).toBe(true);
    expect(result.summary).toMatchObject({
      paths: 9,
      risky: 7,
      approved: 2,
      forest: "clearstream.lab",
    });
  });

  it("derives severity from the edge type, hop count, and disposition", () => {
    const { findings } = parseForestDruid(fs.readFileSync(reportPath, "utf8"), "eng_test", reportPath);
    const byPrincipal = (needle: string) => findings.find((item) => item.title.startsWith(needle));
    expect(byPrincipal("BACKUP-OPERATORS")?.severity).toBe("critical"); // Owns krbtgt, Close
    expect(byPrincipal("HELPDESK")?.severity).toBe("high"); // ForceChangePassword, Close
    expect(byPrincipal("LEGACY-LOB-APP-SVC")?.severity).toBe("medium"); // GenericWrite (high) downgraded once by Monitor
    expect(byPrincipal("WORKSTATION-ADMINS")?.severity).toBe("low"); // MemberOf (high) downgraded by 2 hops + Monitor
  });

  it("maps paths to a Tier 0 control and credential-read edges to the credential control", () => {
    const { findings } = parseForestDruid(fs.readFileSync(reportPath, "utf8"), "eng_test", reportPath);
    const tier0 = findings.find((item) => item.title.startsWith("TIER1-SVC-BACKUP"));
    expect(tier0?.mappedControls[0]).toMatchObject({ cis: "CIS 5.4", nist: "PR.AA-05", iso: "A.8.2" });
    const laps = findings.find((item) => item.title.startsWith("SCCM-SVC"));
    expect(laps?.mappedControls[0]).toMatchObject({ iso: "A.8.5", title: expect.stringMatching(/credential exposure/i) });
    expect(mapForestDruidControl("GenericAll").title).toMatch(/Tier 0/);
  });

  it("accepts a derived JSON export and defaults unclassified paths to risky", () => {
    const json = JSON.stringify({
      paths: [
        { Principal: "SVC-JENKINS", Relationship: "WriteOwner", Target: "Domain Admins", Hops: 1 },
        { Principal: "IT-STAFF", Relationship: "MemberOf", Target: "Domain Admins", Classification: "Tier0" },
      ],
    });
    const { findings, summary } = parseForestDruid(json, "eng_test", "report.json");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("critical"); // WriteOwner dangerous edge, unclassified -> close
    expect(summary).toMatchObject({ risky: 1, approved: 1 });
  });

  it("fails loudly when Principal/Target columns are absent", () => {
    expect(() => parseForestDruid("Foo,Bar\n1,2\n", "eng_test", "x.csv")).toThrow(/not a recognized/i);
  });

  it("rejects reports outside the allowlisted repo paths", () => {
    expect(() =>
      ingestForestDruid({
        engagement: engagement({ scope: { hosts: [], cidrs: [], repoPaths: [path.join(root, "lab/fixtures/openant")] } }),
        reportPath,
      }),
    ).toThrow(/outside the allowlisted/);
  });
});
