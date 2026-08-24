import fs from "node:fs";
import path from "node:path";
import {
  getReportSensor,
  parseBloodHound,
  parseIac,
  parseProwler,
  parseSca,
  parseScap,
  parseScubaGoggles,
  parseSecrets,
  parseTrivy,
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
