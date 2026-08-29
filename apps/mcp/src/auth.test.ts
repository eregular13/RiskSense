import { describe, expect, it } from "vitest";
import { mcpAccessDecision } from "./auth";

describe("mcpAccessDecision", () => {
  it("authorizes when SENSEREADY_MCP_TOKEN is set", () => {
    expect(mcpAccessDecision({ SENSEREADY_MCP_TOKEN: "t" })).toEqual({ authorized: true, reason: "token" });
  });

  it("authorizes when SENSEREADY_API_KEY is set", () => {
    expect(mcpAccessDecision({ SENSEREADY_API_KEY: "k" })).toEqual({ authorized: true, reason: "token" });
  });

  it("refuses by default (no token) so client data is not exposed", () => {
    expect(mcpAccessDecision({})).toEqual({ authorized: false, reason: "no-token" });
  });

  it("treats an empty token as unset", () => {
    expect(mcpAccessDecision({ SENSEREADY_MCP_TOKEN: "" }).authorized).toBe(false);
  });

  it("allows an explicit local-dev opt-out", () => {
    expect(mcpAccessDecision({ SENSEREADY_MCP_ALLOW_UNAUTHENTICATED: "1" })).toEqual({
      authorized: true,
      reason: "explicit-unauthenticated",
    });
  });
});
