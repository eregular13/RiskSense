# Deploying SenseReady

SenseReady ships as a Next.js web console plus an stdio MCP server. This guide
covers a hosted/shared deployment of the web console.

## Requirements

- Node.js 22+ (the SQLite store uses the `node:sqlite` runtime).
- A persistent volume for the SQLite database.

## Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `SENSEREADY_API_KEY` | yes (hosted) | Enables the auth gate. Clients use it as a Bearer/`x-api-key`; the browser exchanges it for a session cookie. |
| `SENSEREADY_DATA_DIR` | recommended | Directory for the SQLite store and per-engagement artifacts. Point at a persistent volume. |
| `RISKREADY_BASE_URL`, `RISKREADY_API_KEY`, `RISKREADY_ORGANISATION_ID` | optional | Live Risk Ready export (dry-run works without them). |
| `SO_API_ENDPOINT`, `SO_CLIENT_ID`, `SO_CLIENT_SECRET` | optional | Security Onion Connect API (read-only). |
| `NUCLEI_BIN_PATH` | optional | Path to the `nuclei` binary if not on `PATH`. |
| `SENSEREADY_MCP_TOKEN` | yes (MCP) | Gates the stdio MCP server. All tools refuse unless this (or `SENSEREADY_API_KEY`) is set. `SENSEREADY_MCP_ALLOW_UNAUTHENTICATED=1` opts out for local dev only. |

## Docker

```bash
docker build -t senseready .
docker run --rm -p 43123:43123 \
  -e SENSEREADY_API_KEY="$(openssl rand -hex 24)" \
  -v senseready-data:/data \
  senseready
```

The image sets `SENSEREADY_DATA_DIR=/data` and exposes port `43123`. A
`HEALTHCHECK` polls `/api/health`.

## Health / readiness

`GET /api/health` returns `{ status: "ok", service, time }` and is
unauthenticated by design so orchestrators can probe it.

## Verifying the auth gate

```bash
# 401 without a key
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:43123/api/engagements
# 200 with the key
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "x-api-key: $SENSEREADY_API_KEY" http://localhost:43123/api/engagements
```

## Client deliverable

Each engagement has a printable assessment report at
`/engagements/<id>/report` (executive summary, posture score/grade, findings by
severity, CIS v8.1 coverage, risk register, and a POA&M remediation roadmap). Use
**Print / Save PDF** to produce a client-facing document.

## CI

`.github/workflows/ci.yml` runs typecheck (packages + web), lint, and unit tests
on every push and pull request.
