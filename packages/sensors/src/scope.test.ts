import { AuthorizationError, ScopeError } from "@senseready/schema";
import {
  assertEngagementRunnable,
  assertNetworkScope,
  assertRepoInScope,
  assertRepoScope,
  assertTargetInScope,
  hostMatches,
  ipInCidr,
  ipv4ToInt,
  isHostInScope,
  parseTargetHost,
} from "./scope";

describe("parseTargetHost", () => {
  it("extracts hosts from URLs, host:port, and bare names", () => {
    expect(parseTargetHost("http://localhost:30080/login")).toBe("localhost");
    expect(parseTargetHost("https://app.client.internal")).toBe("app.client.internal");
    expect(parseTargetHost("10.9.1.4:443")).toBe("10.9.1.4");
    expect(parseTargetHost("juiceshop.lab")).toBe("juiceshop.lab");
  });
});

describe("cidr matching", () => {
  it("includes addresses inside the prefix and rejects others", () => {
    expect(ipInCidr("10.2.0.15", "10.2.0.0/24")).toBe(true);
    expect(ipInCidr("10.2.1.15", "10.2.0.0/24")).toBe(false);
    expect(ipInCidr("127.0.0.1", "127.0.0.1/32")).toBe(true);
    expect(ipv4ToInt("256.0.0.1")).toBeNull();
  });
});

describe("assertTargetInScope", () => {
  const scope = {
    hosts: ["localhost", "*.client.internal"],
    cidrs: ["10.8.0.0/24"],
    repoPaths: ["/opt/client-app"],
  };

  it("allows listed hosts, wildcards, and CIDRs", () => {
    expect(assertTargetInScope("http://localhost:30080", scope)).toBe("localhost");
    expect(assertTargetInScope("https://api.client.internal", scope)).toBe(
      "api.client.internal",
    );
    expect(assertTargetInScope("10.8.0.22:443", scope)).toBe("10.8.0.22");
  });

  it("blocks hosts outside the allowlist", () => {
    expect(() => assertTargetInScope("https://evil.example", scope)).toThrow(ScopeError);
    expect(() => assertTargetInScope("10.9.0.1", scope)).toThrow(/outside the engagement/);
    expect(isHostInScope("client.internal", scope)).toBe(false);
    expect(hostMatches("api.client.internal", "*.client.internal")).toBe(true);
  });
});

describe("assertRepoInScope", () => {
  const scope = {
    hosts: [],
    cidrs: [],
    repoPaths: ["/workspace/lab/fixtures/openant"],
  };

  it("allows nested report files and rejects sibling paths", () => {
    expect(
      assertRepoInScope("/workspace/lab/fixtures/openant/report.json", scope),
    ).toBe("/workspace/lab/fixtures/openant/report.json");
    expect(() =>
      assertRepoInScope("/workspace/lab/fixtures/nuclei/sample.jsonl", scope),
    ).toThrow(ScopeError);
  });
});

describe("assertEngagementRunnable", () => {
  it("requires acknowledged ROE, an approver, notes, and a non-empty scope", () => {
    const base = {
      id: "e1",
      clientName: "ClearStream",
      title: "Lab",
      status: "draft" as const,
      notes: "",
      createdAt: "2026-08-23T00:00:00.000Z",
      updatedAt: "2026-08-23T00:00:00.000Z",
      authorization: {
        authorizedBy: "",
        authorizedAt: "",
        roeNotes: "",
        acknowledged: false,
      },
      scope: { hosts: [] as string[], cidrs: [] as string[], repoPaths: [] as string[] },
    };

    expect(() => assertEngagementRunnable(base)).toThrow(AuthorizationError);

    const authed = {
      ...base,
      authorization: {
        authorizedBy: "A. Consultant",
        authorizedAt: "2026-08-23T00:00:00.000Z",
        roeNotes: "Lab only. Juice Shop and fixtures.",
        acknowledged: true,
      },
    };
    expect(() => assertEngagementRunnable(authed)).toThrow(ScopeError);

    const scoped = {
      ...authed,
      scope: { hosts: ["localhost"], cidrs: [], repoPaths: [] },
    };
    expect(() => assertEngagementRunnable(scoped)).not.toThrow();
    expect(() => assertNetworkScope(scoped)).not.toThrow();
    expect(() => assertRepoScope(scoped)).toThrow(/repository/);
  });
});
