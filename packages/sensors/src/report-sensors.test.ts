import fs from "node:fs";
import path from "node:path";
import {
  cisCoverage,
  getReportSensor,
  parseAssetInventory,
  parseAttestation,
  parseBackup,
  parseBloodHound,
  parseEdr,
  parseIac,
  parseNetDevice,
  parsePentest,
  parseProwler,
  parseSca,
  parseScap,
  parseScubaGoggles,
  parseSecrets,
  parseTraining,
  parseTrivy,
  parseVendorRisk,
  parseVulnScanner,
  REPORT_SENSORS,
} from "./index";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../..");
const ctx = (fixture: string) => ({ engagementId: "eng_test", artifactPath: path.join(root, fixture) });
const read = (fixture: string) => fs.readFileSync(path.join(root, fixture), "utf8");

describe("prowler sensor", () => {
  it("surfaces failed cloud checks and maps by service", () => {
    const { findings, summary } = parseProwler(read("lab/fixtures/prowler/prowler-findings.csv"), ctx("x"));
    expect(findings).toHaveLength(5);
    expect(summary).toMatchObject({ failed: 5, passed: 2 });
    const iam = findings.find((f) => f.title.includes("without MFA"));
    expect(iam?.mappedControls[0]).toMatchObject({ cis: "CIS 6.8" });
    expect(findings.find((f) => f.title.includes("not encrypted"))?.mappedControls[0].iso).toBe("A.8.24");
  });

  it("fails loudly on unrecognized input", () => {
    expect(() => parseProwler("a,b\n1,2\n", ctx("x"))).toThrow(/not a recognized/i);
  });
});

describe("vulnerability scanner sensor", () => {
  it("ingests vulnerabilities and skips informational plugins", () => {
    const { findings } = parseVulnScanner(read("lab/fixtures/vuln-scanner/nessus-scan.csv"), ctx("x"));
    expect(findings).toHaveLength(4);
    const log4shell = findings.find((f) => f.title.includes("Log4Shell"));
    expect(log4shell?.severity).toBe("critical");
    expect(log4shell?.cve).toContain("CVE-2021-44228");
    expect(log4shell?.mappedControls[0]).toMatchObject({ cis: "CIS 7.4", iso: "A.8.8" });
  });
});

describe("scap / cis-cat sensor", () => {
  it("ingests failed benchmark rules and maps by topic", () => {
    const { findings, summary } = parseScap(read("lab/fixtures/scap/cis-cat-results.csv"), ctx("x"));
    expect(summary).toMatchObject({ failed: 4, passed: 1 });
    expect(findings.find((f) => f.title.includes("SSH root login"))?.mappedControls[0].iso).toBe("A.8.24");
    expect(findings.find((f) => f.title.includes("firewall"))?.mappedControls[0].iso).toBe("A.8.20");
  });
});

describe("trivy sensor", () => {
  it("ingests image vulnerabilities and misconfigurations", () => {
    const { findings, summary } = parseTrivy(read("lab/fixtures/trivy/trivy-report.json"), ctx("x"));
    expect(summary).toMatchObject({ vulnerabilities: 2, misconfigurations: 1 });
    expect(findings.find((f) => f.title.includes("CVE-2022-37434"))?.severity).toBe("critical");
    expect(findings.find((f) => f.tags.includes("misconfig"))?.mappedControls[0].iso).toBe("A.8.9");
  });

  it("fails loudly without a Results array", () => {
    expect(() => parseTrivy("{}", ctx("x"))).toThrow(/not a recognized/i);
  });
});

describe("sca (osv) sensor", () => {
  it("ingests vulnerable dependencies with group severity", () => {
    const { findings, summary } = parseSca(read("lab/fixtures/sca/osv-scanner.json"), ctx("x"));
    expect(summary).toMatchObject({ vulnerabilities: 2 });
    expect(findings.find((f) => f.title.includes("minimist"))?.severity).toBe("critical");
    expect(findings.every((f) => f.mappedControls[0].iso === "A.8.28")).toBe(true);
  });
});

describe("iac sensor", () => {
  it("ingests Checkov failed checks", () => {
    const { findings } = parseIac(read("lab/fixtures/iac/checkov-results.json"), ctx("x"));
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.mappedControls[0].iso === "A.8.25")).toBe(true);
  });
});

describe("secrets sensor", () => {
  it("ingests leaks and redacts the secret value", () => {
    const { findings } = parseSecrets(read("lab/fixtures/secrets/gitleaks-report.json"), ctx("x"));
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.severity === "high")).toBe(true);
    expect(findings.every((f) => f.mappedControls[0].iso === "A.8.5")).toBe(true);
    const raw = findings[0]!.raw as Record<string, unknown>;
    expect(raw.Secret).toBe("[redacted]");
  });
});

describe("scubagoggles sensor", () => {
  it("ingests Google Workspace baseline gaps with google product mappings", () => {
    const { findings, summary } = parseScubaGoggles(read("lab/fixtures/scubagoggles/ScubaResults.json"), ctx("x"));
    expect(findings).toHaveLength(3);
    expect(summary).toMatchObject({ failures: 3, passes: 1 });
    expect(findings.every((f) => f.source === "scubagoggles")).toBe(true);
    expect(findings.find((f) => f.title.includes("2-Step"))?.mappedControls[0].cis).toBe("CIS 6.8");
  });
});

describe("bloodhound sensor", () => {
  it("ingests attack paths and maps to Tier 0 protection", () => {
    const { findings } = parseBloodHound(read("lab/fixtures/bloodhound/bloodhound-paths.csv"), ctx("x"));
    expect(findings).toHaveLength(5);
    expect(findings.find((f) => f.title.includes("GenericAll"))?.severity).toBe("critical");
    expect(findings.every((f) => f.mappedControls[0].iso === "A.8.2")).toBe(true);
  });
});

describe("control attestation sensor (blind-spot filler)", () => {
  it("turns not-met/partial safeguards into gaps mapped to the row's own control", () => {
    const { findings, summary } = parseAttestation(read("lab/fixtures/attestation/cis-self-assessment.csv"), ctx("x"));
    expect(summary).toMatchObject({ gaps: 14, met: 2, safeguards: 16 });
    const ir = findings.find((f) => f.title.startsWith("17.1"));
    expect(ir?.mappedControls[0]).toMatchObject({ cis: "CIS 17.1", nist: "RS.MA-01" });
    const pentest = findings.find((f) => f.title.startsWith("18.1"));
    expect(pentest?.mappedControls[0].cis).toBe("CIS 18.1");
  });

  it("fails loudly on unrecognized input", () => {
    expect(() => parseAttestation("a,b\n1,2\n", ctx("x"))).toThrow(/not a recognized/i);
  });
});

describe("blind-spot technical sensors", () => {
  it("asset inventory flags unmanaged/unauthorized assets (Control 1)", () => {
    const { findings } = parseAssetInventory(read("lab/fixtures/asset-inventory/asset-inventory.csv"), ctx("x"));
    expect(findings).toHaveLength(3);
    expect(findings.find((f) => f.title.includes("rogue-ap-01"))?.severity).toBe("high");
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 1.1")).toBe(true);
  });

  it("backup flags failing/unencrypted/untested systems (Control 11)", () => {
    const { findings, summary } = parseBackup(read("lab/fixtures/backup/backup-report.csv"), ctx("x"));
    expect(summary).toMatchObject({ systems: 5, atRisk: 4 });
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 11.1")).toBe(true);
  });

  it("edr flags detections and coverage gaps (Control 10)", () => {
    const { findings, summary } = parseEdr(read("lab/fixtures/edr/edr-detections.csv"), ctx("x"));
    expect(summary).toMatchObject({ endpoints: 4, detections: 2 });
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 10.7")).toBe(true);
  });

  it("network device audit flags failed checks (Control 12)", () => {
    const { findings } = parseNetDevice(read("lab/fixtures/netdevice/network-device-audit.csv"), ctx("x"));
    expect(findings).toHaveLength(3);
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 12.4")).toBe(true);
  });

  it("vendor risk flags providers below threshold (Control 15)", () => {
    const { findings } = parseVendorRisk(read("lab/fixtures/vendor-risk/vendor-ratings.csv"), ctx("x"));
    expect(findings).toHaveLength(3); // D, F, C (B excluded)
    expect(findings.find((f) => f.title.includes("MailChimp"))?.severity).toBe("critical");
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 15.1")).toBe(true);
  });

  it("training flags incomplete/overdue/phish-failed users (Control 14)", () => {
    const { findings } = parseTraining(read("lab/fixtures/training/awareness-training.csv"), ctx("x"));
    expect(findings).toHaveLength(3);
    expect(findings.find((f) => f.title.includes("bwong"))?.severity).toBe("high");
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 14.1")).toBe(true);
  });

  it("pentest flags open findings (Control 18)", () => {
    const { findings, summary } = parsePentest(read("lab/fixtures/pentest/pentest-findings.csv"), ctx("x"));
    expect(summary).toMatchObject({ findings: 4, open: 3 });
    expect(findings.find((f) => f.title.includes("SQL injection"))?.severity).toBe("critical");
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 18.1")).toBe(true);
  });
});

describe("CIS v8.1 coverage", () => {
  it("covers all 18 controls with at least one sensor (no blind spots)", () => {
    const coverage = cisCoverage();
    expect(coverage.totalControls).toBe(18);
    expect(coverage.totalSafeguards).toBe(153);
    const blindSpots = coverage.controls.filter((c) => !c.covered).map((c) => c.control);
    expect(blindSpots).toEqual([]);
    expect(coverage.coveredControls).toBe(18);
  });
});

describe("report sensor registry", () => {
  it("every registered sensor has a parseable bundled fixture", () => {
    expect(REPORT_SENSORS.length).toBeGreaterThanOrEqual(12);
    for (const sensor of REPORT_SENSORS) {
      const fixturePath = path.join(root, sensor.fixture);
      expect(fs.existsSync(fixturePath), `${sensor.id} fixture exists`).toBe(true);
      const result = sensor.parse(read(sensor.fixture), ctx(sensor.fixture));
      expect(result.findings.length, `${sensor.id} produced findings`).toBeGreaterThan(0);
      expect(result.findings.every((f) => f.source === sensor.id)).toBe(true);
      expect(typeof sensor.summaryMessage(result.summary)).toBe("string");
    }
  });

  it("looks up sensors by id", () => {
    expect(getReportSensor("prowler")?.label).toMatch(/Prowler/);
    expect(getReportSensor("nope")).toBeUndefined();
  });
});
