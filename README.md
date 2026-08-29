# SenseReady

SenseReady is a consultant workstation that gives [Risk Ready](https://github.com/riskreadyeu/riskready-community) environmental sensors.

Risk Ready remains the GRC system of record (risks, controls, evidence, treatments, human approval). SenseReady collects authorized telemetry, normalizes it, maps it to **CIS Controls v8**, **NIST CSF 2.0**, and **ISO/IEC 27001:2022**, then exports a proposal bundle.

It is not a pentest platform. HexStrike and other exploit runners are not wired in. OpenAnt is ingest-only (no verify / dynamic-test). Nuclei runs detection templates against hosts you allowlist.

## What you can do

1. Record a client engagement and rules of engagement.
2. Allowlist hosts, CIDRs, and repository/report paths. Sensors refuse everything else.
3. Collect:
   - **Nuclei** against scoped URLs (or load the Juice Shop fixture if Nuclei is not installed)
   - **Security Onion** alerts through a mock Connect API, or a live Pro manager
   - **OpenAnt** report JSON/markdown from an allowlisted path
   - **External scanner JSON** (Nuclei JSONL or `{ tool, findings }`)
4. Generate a GRC plan (risks on Risk Ready’s 5×5 matrix, nonconformities, evidence, treatments).
5. Review the **assessment report** — a printable client deliverable with an overall posture score/grade, findings by severity, CIS v8.1 coverage, risk register, and a POA&M remediation roadmap (`/engagements/<id>/report`).
6. Dry-run export to Risk Ready. Live POST never calls approve endpoints.

## Run locally

You need Node 22+. Docker is optional (Juice Shop as a live Nuclei target).

```bash
cp .env.example .env
npm install
npm run lab:mock-so
# in another terminal:
npm run seed
npm run dev
```

Open [http://127.0.0.1:43123](http://127.0.0.1:43123). Use **Load lab engagement**, then Collect → Findings → GRC plan → Risk Ready.

If Docker is available you can also start Juice Shop and the mock SO grid together:

```bash
npm run lab:up
```

Without Docker, `npm run lab:mock-so` serves the Security Onion mock on port 18443. Nuclei can still be demonstrated with the bundled fixture when the binary is not installed.

| Lab service | Port | Purpose |
|---|---|---|
| SenseReady web | 43123 | Consultant console |
| OWASP Juice Shop | 30080 | Authorized Nuclei target |
| Mock Security Onion | 18443 | OAuth + `/connect/events` |

### MCP server

```bash
npm run mcp
```

Cursor / Claude Desktop config:

```json
{
  "mcpServers": {
    "senseready": {
      "command": "npx",
      "args": ["tsx", "apps/mcp/src/index.ts"],
      "cwd": "/path/to/senseready",
      "env": {
        "SENSEREADY_DATA_DIR": "/path/to/senseready/data",
        "SENSEREADY_MCP_TOKEN": "your-mcp-access-token"
      }
    }
  }
}
```

Tools include `create_engagement`, `set_scope`, `run_nuclei`, `ingest_openant`, `ingest_scanner_json`, `query_security_onion`, `generate_grc_plan`, and `export_riskready` (dry-run by default).

## Access control

Set `SENSEREADY_API_KEY` to lock the console and API. When set, browser users log
in at `/login` (exchanging the key for an httpOnly session cookie) and API clients
send `Authorization: Bearer <key>` or `x-api-key: <key>`; unauthenticated `/api/*`
requests return `401`. `/api/health` stays public. When unset, auth is disabled for
local development — **set it in any shared deployment.** The stdio MCP server gates
**all** tools behind a token: it refuses every tool unless launched with
`SENSEREADY_MCP_TOKEN` (or `SENSEREADY_API_KEY`); use
`SENSEREADY_MCP_ALLOW_UNAUTHENTICATED=1` for local dev only. See
[SECURITY.md](SECURITY.md) and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Point at real systems

Copy `.env.example` and set:

- `SO_API_ENDPOINT`, `SO_CLIENT_ID`, `SO_CLIENT_SECRET` — Security Onion Pro Connect API (read: `events/read`, `detections/read`, `playbooks/read`). This Cloud / laptop lab cannot host a Security Onion grid.
- `NUCLEI_BIN_PATH` — if `nuclei` is not on `PATH`
- `RISKREADY_BASE_URL`, `RISKREADY_API_KEY`, `RISKREADY_ORGANISATION_ID` — optional live export

Dry-run export always writes `data/engagements/<id>/sensors/export/*.json`, including `mcpProposals` for Risk Ready’s `propose_create_*` tools.

## Tests

```bash
npm test
```

Coverage is the scope gate, control mapper, Risk Ready bundle shape, and fixture ingest.

## Layout

- `apps/web` — Next.js console
- `apps/mcp` — stdio MCP server
- `packages/schema` — engagement and finding types
- `packages/sensors` — scope gate and adapters
- `packages/controls` — CIS / NIST / ISO mapping
- `packages/riskready` — export bundle
- `packages/store` — SQLite under `data/`
- `packages/engine` — shared use-cases
- `lab/` — Juice Shop, mock Security Onion, fixtures

## Rules of engagement

Only scan systems you are authorized to test. SenseReady enforces an allowlist; it does not replace a signed engagement letter. Do not point Nuclei at the public internet from this lab.
