import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ingestExternal, ingestOpenAnt, parseNucleiJsonl } from "./index";
import type { Engagement } from "@senseready/schema";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../..");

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
      hosts: ["localhost", "127.0.0.1", "*.lab"],
      cidrs: ["127.0.0.1/32"],
      repoPaths: [
        path.join(root, "lab/fixtures/openant"),
        path.join(root, "lab/fixtures/external"),
      ],
    },
    createdAt: "2026-08-23T00:00:00.000Z",
    updatedAt: "2026-08-23T00:00:00.000Z",
    ...overrides,
  };
}

describe("nuclei fixture parse", () => {
  it("reads JSONL detections for localhost", () => {
    const text = fs.readFileSync(path.join(root, "lab/fixtures/nuclei/juiceshop.jsonl"), "utf8");
    const findings = parseNucleiJsonl(text, "eng_test", "fixture.jsonl");
    expect(findings.length).toBeGreaterThanOrEqual(4);
    expect(findings.every((item) => item.source === "nuclei")).toBe(true);
    expect(findings.some((item) => item.tags.includes("misconfig"))).toBe(true);
  });
});

describe("openant ingest", () => {
  it("imports the fixture report", () => {
    const result = ingestOpenAnt({
      engagement: engagement(),
      reportPath: path.join(root, "lab/fixtures/openant/report.json"),
    });
    expect(result.findings).toHaveLength(3);
    expect(result.findings.some((item) => item.cwe.includes("CWE-89"))).toBe(true);
  });

  it("rejects reports outside repo scope", () => {
    expect(() =>
      ingestOpenAnt({
        engagement: engagement(),
        reportPath: path.join(root, "lab/fixtures/nuclei/juiceshop.jsonl"),
      }),
    ).toThrow(/outside the allowlisted/);
  });
});

describe("external ingest", () => {
  it("imports nmap-style JSON for in-scope hosts", () => {
    const tmp = path.join(os.tmpdir(), `sr-ext-${Date.now()}.json`);
    const payload = fs.readFileSync(path.join(root, "lab/fixtures/external/scanner.json"), "utf8");
    const result = ingestExternal({
      engagement: engagement(),
      payload,
      artifactPath: tmp,
    });
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.tool === "nmap" || result.findings[0]?.tags.includes("nmap")).toBe(true);
  });

  it("drops out-of-scope hosts", () => {
    const tmp = path.join(os.tmpdir(), `sr-ext-oos-${Date.now()}.json`);
    const result = ingestExternal({
      engagement: engagement(),
      payload: {
        tool: "nmap",
        findings: [
          {
            title: "Out of scope",
            severity: "high",
            asset: "8.8.8.8",
            description: "Should be dropped",
            tags: ["inventory"],
          },
        ],
      },
      artifactPath: tmp,
    });
    expect(result.findings).toHaveLength(0);
  });
});
