export type McpAccess = { authorized: boolean; reason: "token" | "explicit-unauthenticated" | "no-token" };

/**
 * Access control for the stdio MCP server. The process boundary is the auth
 * boundary: a caller can only reach this server if the operator launched it with
 * the configured token in its environment (the same way an MCP client config
 * injects secrets). Without a token, every tool — read and write — is refused,
 * so client data is not exposed. `SENSEREADY_MCP_ALLOW_UNAUTHENTICATED=1` is an
 * explicit local-dev opt-out.
 */
export function mcpAccessDecision(env: NodeJS.ProcessEnv): McpAccess {
  const token = env.SENSEREADY_MCP_TOKEN ?? env.SENSEREADY_API_KEY ?? "";
  if (token.length > 0) return { authorized: true, reason: "token" };
  if (env.SENSEREADY_MCP_ALLOW_UNAUTHENTICATED === "1") {
    return { authorized: true, reason: "explicit-unauthenticated" };
  }
  return { authorized: false, reason: "no-token" };
}

export const MCP_ACCESS_DENIED = {
  error: "MCP access is disabled.",
  hint: "Launch the server with SENSEREADY_MCP_TOKEN (or SENSEREADY_API_KEY) set. For local dev only, set SENSEREADY_MCP_ALLOW_UNAUTHENTICATED=1.",
} as const;
