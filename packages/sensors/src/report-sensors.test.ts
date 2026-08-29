import fs from "node:fs";
import path from "node:path";
import {
  cisCoverage,
  getReportSensor,
  parseAssetInventory,
  parseAttackSurface,
  parseAttestation,
  parseBackup,
  parseBreachExposure,
  parseExposedServices,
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
  it("has no blind spots, with Control 17 honestly marked self-asserted (attestation only)", () => {
    const coverage = cisCoverage();
    expect(coverage.totalControls).toBe(18);
    expect(coverage.totalSafeguards).toBe(153);
    expect(coverage.blindSpots).toBe(0);
    // Incident Response has no technical sensor — it must be self-asserted, not "evidenced".
    const ir = coverage.controls.find((c) => c.control === "17");
    expect(ir?.tier).toBe("self_asserted");
    expect(coverage.evidencedControls).toBe(17);
    expect(coverage.selfAssertedControls).toBe(1);
  });

  it("every sensor's declared cisControls is a superset of what its fixture emits", () => {
    for (const sensor of REPORT_SENSORS) {
      const { findings } = sensor.parse(read(sensor.fixture), ctx(sensor.fixture));
      const emitted = new Set(
        findings.flatMap((f) => f.mappedControls.map((c) => c.cis.replace(/^CIS\s*/i, "").split(".")[0])),
      );
      const declared = new Set(sensor.cisControls ?? []);
      for (const family of emitted) {
        expect(declared.has(family), `${sensor.id} emits CIS ${family} but does not declare it`).toBe(true);
      }
    }
  });
});

describe("external attack surface (OSINT) sensors", () => {
  it("attack_surface: live hosts are assets, risky panels are exposures (Control 1 + 12)", () => {
    const { findings, summary } = parseAttackSurface(read("lab/fixtures/attack-surface/attack-surface.csv"), ctx("x"));
    expect(findings).toHaveLength(5); // 6 rows, 1 down host skipped
    expect(summary).toMatchObject({ hosts: 5, exposed: 3 });
    expect(findings.find((f) => f.title.includes("vpn"))?.mappedControls[0].cis).toBe("CIS 12.2");
    expect(findings.find((f) => f.title.includes("app.clearstream"))?.mappedControls[0].cis).toBe("CIS 1.1");
  });

  it("exposed_services: risky ports/products and CVEs (Control 12 + 7), Shodan JSON", () => {
    const { findings, summary } = parseExposedServices(read("lab/fixtures/exposed-services/shodan-export.json"), ctx("x"));
    expect(summary).toMatchObject({ services: 5 });
    const cveFinding = findings.find((f) => f.cve.includes("CVE-2021-23017"));
    expect(cveFinding?.mappedControls[0].cis).toBe("CIS 7.4");
    expect(findings.find((f) => f.title.includes("Remote Desktop"))?.severity).toBe("high");
  });

  it("breach_exposure: exposed credentials map to compromised-credential monitoring (Control 5)", () => {
    const { findings } = parseBreachExposure(read("lab/fixtures/breach-exposure/breach-exposure.csv"), ctx("x"));
    expect(findings).toHaveLength(3);
    expect(findings.find((f) => f.title.includes("jdoe"))?.severity).toBe("high"); // passwords exposed
    expect(findings.find((f) => f.title.includes("bwong"))?.severity).toBe("medium"); // only password hints
    expect(findings.every((f) => f.mappedControls[0].cis === "CIS 5.2")).toBe(true);
  });

  it("exposed_services: parses JSONL (subfinder/httpx/shodan real output)", () => {
    const jsonl =
      '{"ip_str":"203.0.113.30","port":3389,"product":"RDP","hostnames":["rdp.acme.com"]}\n{"ip_str":"203.0.113.31","port":80,"product":"nginx","hostnames":["www.acme.com"]}';
    const { findings } = parseExposedServices(jsonl, ctx("x"));
    expect(findings).toHaveLength(2);
  });

  it("exposed_services: unverified Shodan CVE is not promoted to a confirmed vulnerability", () => {
    const json = JSON.stringify([
      { ip_str: "1.2.3.4", port: 443, product: "nginx", hostnames: ["a.com"], vulns: { "CVE-2021-23017": { verified: false } } },
    ]);
    const { findings } = parseExposedServices(json, ctx("x"));
    expect(findings[0]?.mappedControls[0].cis).toBe("CIS 12.2"); // network exposure, not VULN_MGMT
    expect(findings[0]?.tags).toContain("cve-unverified");
  });

  it("exposed_services: a CVE-shaped key outside vulns.* does not fabricate a vulnerability", () => {
    const json = JSON.stringify([
      { ip_str: "1.2.3.4", port: 22, product: "OpenSSH", hostnames: ["a.com"], opts: { "cve-2014-0160-test": "passed" } },
    ]);
    const { findings } = parseExposedServices(json, ctx("x"));
    expect(findings[0]?.mappedControls[0].cis).not.toBe("CIS 7.4");
    expect(findings[0]?.cve).toEqual([]);
  });

  it("breach_exposure: accepts real HIBP shapes (array of {email,breaches} and account-keyed map)", () => {
    const arr = JSON.stringify([
      { email: "user@acme.com", breaches: [{ Name: "LinkedIn", DataClasses: ["Email addresses", "Passwords"] }] },
    ]);
    expect(parseBreachExposure(arr, ctx("x")).findings).toHaveLength(1);
    const map = JSON.stringify({
      "a@acme.com": [{ Name: "Dropbox", DataClasses: ["Email addresses", "Passwords"] }],
      "b@acme.com": [{ Name: "Adobe", DataClasses: ["Email addresses", "Password hints"] }],
    });
    const { findings } = parseBreachExposure(map, ctx("x"));
    expect(findings).toHaveLength(2);
    expect(findings.find((f) => f.title.includes("a@acme.com"))?.severity).toBe("high");
  });

  it("breach_exposure: a breach exposing both passwords and hints is high (not downgraded)", () => {
    const { findings } = parseBreachExposure(
      'Email,Breach,DataClasses\nx@acme.com,Adobe,"Email addresses, Passwords, Password hints"\n',
      ctx("x"),
    );
    expect(findings[0]?.severity).toBe("high");
  });

  it("attack_surface: dev/test are host labels, not title keywords; known assets are info", () => {
    const { findings } = parseAttackSurface("Host,Title\nwww.acme.com,Speed test results\ndevops.acme.com,Home\n", ctx("x"));
    expect(findings.find((f) => f.title.includes("www.acme.com"))?.severity).toBe("info"); // "test" in title not flagged
    expect(findings.find((f) => f.title.includes("devops.acme.com"))?.severity).toBe("high"); // dev host label
  });

  it("attack_surface: drops rows outside the engagement's authorized domain scope", () => {
    const scopedCtx = {
      engagementId: "e",
      artifactPath: "x",
      scope: { hosts: ["*.clearstream.com"], cidrs: [], repoPaths: [] },
    };
    const { findings } = parseAttackSurface(
      "Host,Status\napp.clearstream.com,live\nevil.attacker.com,live\n",
      scopedCtx,
    );
    expect(findings.map((f) => f.asset)).toEqual(["app.clearstream.com"]);
  });
});

describe("regression: exact status matching and honest severities", () => {
  it("training: 'incomplete' is a gap even without a phishing failure (substring bug)", () => {
    const { findings } = parseTraining("User,Status,Phishing\nalice,incomplete,pass\n", ctx("x"));
    expect(findings).toHaveLength(1);
  });

  it("netdevice: 'non-compliant' is a failed check (substring bug)", () => {
    const { findings } = parseNetDevice("Device,Check,Status\nsw1,Weak config,non-compliant\n", ctx("x"));
    expect(findings).toHaveLength(1);
  });

  it("pentest: 'unresolved' / 'not fixed' stay open (substring bug)", () => {
    expect(parsePentest("Title,Status\nXSS,unresolved\n", ctx("x")).findings).toHaveLength(1);
    expect(parsePentest("Title,Status\nXSS,not fixed\n", ctx("x")).findings).toHaveLength(1);
  });

  it("backup: 'not encrypted' and 'completed with errors' are flagged (substring bug)", () => {
    const { findings } = parseBackup(
      "System,Status,Encrypted\nfs1,success,not encrypted\nfs2,completed with errors,true\n",
      ctx("x"),
    );
    expect(findings).toHaveLength(2);
  });

  it("edr: benign coverage values ('normal', 'known good') are not flagged as uncovered", () => {
    const { findings } = parseEdr(
      "Host,Detection,Coverage\nh1,,normal\nh2,,known good\nh3,,no\n",
      ctx("x"),
    );
    expect(findings).toHaveLength(1); // only h3 (coverage=no)
    expect(findings[0]?.title).toContain("h3");
  });

  it("vendor risk: a well-rated or unrated vendor is not fabricated into a critical finding", () => {
    expect(parseVendorRisk("Vendor,Grade,Issues\nGoodCo,A,none\n", ctx("x")).findings).toHaveLength(0);
    expect(parseVendorRisk("Vendor,Rating\nBitCo,720\n", ctx("x")).findings).toHaveLength(0);
    expect(parseVendorRisk("Vendor,Criticality\nUnknownCo,high\n", ctx("x")).findings).toHaveLength(0);
  });

  it("attestation: a blank/unknown status is not-assessed, not a high gap", () => {
    const { findings, summary } = parseAttestation(
      "Safeguard,Title,Status\n1.1,Asset inventory,\n2.1,Software inventory,not-met\n",
      ctx("x"),
    );
    expect(findings).toHaveLength(1); // only the explicit not-met
    expect(summary).toMatchObject({ gaps: 1, notAssessed: 1 });
  });

  it("prowler: parses a nested OCSF-shaped JSON finding (not stringified)", () => {
    const ocsf = JSON.stringify([
      {
        severity: "High",
        status_code: "FAIL",
        finding_info: { title: "S3 bucket is public", uid: "abc" },
        cloud: { provider: "aws", region: "us-east-1" },
        resources: [{ uid: "arn:aws:s3:::demo" }],
        risk_details: "Publicly readable bucket.",
      },
    ]);
    const { findings } = parseProwler(ocsf, ctx("x"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toBe("S3 bucket is public");
    expect(findings[0]?.severity).toBe("high");
    expect(findings[0]?.asset).toContain("arn:aws:s3:::demo");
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
