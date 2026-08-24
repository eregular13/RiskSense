# SenseReady security model

SenseReady handles client security data (findings, scope, evidence). It is built
to be safe by default and lockable for shared/hosted use.

## Read-only, ingest-first posture

- Sensors are **ingest-only or detection-only**. No exploit/verify tooling is wired
  in. OpenAnt is ingest-only; Nuclei runs detection templates against allowlisted
  hosts only.
- All parsing is fail-loud and normalized to CIS v8.1 / NIST CSF 2.0 / ISO 27001:2022.

## Scope enforcement

- Every engagement carries an allowlist of `hosts`, `cidrs`, and `repoPaths`.
- Sensors refuse anything outside the envelope. Report paths are canonicalized
  with `realpath` before the scope check to prevent symlink escapes.
- OSINT sensors additionally filter findings to in-scope hosts/CIDRs/email domains.

## Authentication

The web console and API are gated by an access key.

- Set `SENSEREADY_API_KEY` to enforce authentication. When set:
  - Browser users are redirected to `/login` and exchange the key for an
    httpOnly `sr_session` cookie.
  - API/automation clients send `Authorization: Bearer <key>` or `x-api-key: <key>`.
  - Unauthenticated `/api/*` requests return `401`. `/api/health` and `/login`
    stay public.
- When `SENSEREADY_API_KEY` is unset, auth is disabled for local development. **Set
  it in any shared or hosted deployment.**

### MCP access control

The MCP server is stdio-based and runs in the operator's trusted local context. It
is **read-only by default**: engagement/ingest/plan/export (write and network-egress)
tools are disabled unless the operator sets `SENSEREADY_MCP_ALLOW_WRITES=1` (or
`SENSEREADY_API_KEY`). Read tools (list, health, findings) remain available.

## Network egress

- The only outbound writes are the optional Risk Ready export, which requires
  `RISKREADY_BASE_URL` + `RISKREADY_API_KEY`. Live export never calls approve
  endpoints. Dry-run is the default everywhere.
- Security Onion queries are read-only against the configured Connect API.

## Data handling

- Findings are stored in a local SQLite database under `SENSEREADY_DATA_DIR`
  (default `data/`). Secret-like raw values are redacted before persistence.
- Findings use content-stable IDs so re-ingest upserts instead of duplicating.

## Reporting a vulnerability

Open a private security advisory or contact the maintainers. Do not file public
issues for undisclosed vulnerabilities.
