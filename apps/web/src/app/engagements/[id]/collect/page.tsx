"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Textarea } from "@/components/ui/input";
import { StatusBadge } from "@/components/severity-badge";
import { useOverview } from "@/lib/use-overview";

export default function CollectPage() {
  const params = useParams<{ id: string }>();
  const { data, error, loading, reload } = useOverview(params.id);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [nucleiTarget, setNucleiTarget] = useState("http://localhost:30080");
  const [externalJson, setExternalJson] = useState("");

  async function post(path: string, body: unknown, label: string) {
    setBusy(label);
    setMessage(null);
    try {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "Request failed");
      const count = Array.isArray(payload.findings) ? payload.findings.length : payload.findingCount;
      setMessage(`${label} finished with ${count ?? 0} finding(s).`);
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  if (loading) return <p className="text-sm text-zinc-400">Loading sensors…</p>;
  if (error || !data) {
    return <p className="text-sm text-red-300">{error || "Not found"}</p>;
  }

  const nuclei = data.sensors.find((sensor) => sensor.id === "nuclei");

  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold">Collect</h1>
        <p className="mt-1 text-sm text-zinc-400">
          Every run is checked against the engagement allowlist. Out-of-scope hosts are refused.
        </p>
      </div>

      {message && (
        <div className="rounded-lg border border-zinc-700 bg-zinc-900 px-4 py-3 text-sm text-zinc-200">
          {message}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        {data.sensors.map((sensor) => (
          <Card key={sensor.id}>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle>{sensor.label}</CardTitle>
                <StatusBadge status={sensor.status} />
              </div>
              <CardDescription>{sensor.detail}</CardDescription>
            </CardHeader>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Nuclei</CardTitle>
          <CardDescription>
            Detection templates only. Default lab target is Juice Shop on port 30080.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          <div className="grid gap-2">
            <Label htmlFor="target">Target URL (must be in scope)</Label>
            <Input
              id="target"
              value={nucleiTarget}
              onChange={(event) => setNucleiTarget(event.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              disabled={Boolean(busy)}
              onClick={() =>
                void post(
                  `/api/engagements/${params.id}/sensors/nuclei`,
                  { targets: [nucleiTarget] },
                  "Nuclei scan",
                )
              }
            >
              {busy === "Nuclei scan" ? "Scanning…" : "Run Nuclei"}
            </Button>
            <Button
              variant="secondary"
              disabled={Boolean(busy)}
              onClick={() =>
                void post(
                  `/api/engagements/${params.id}/sensors/nuclei`,
                  { fixture: true },
                  "Nuclei fixture",
                )
              }
            >
              Load lab fixture
            </Button>
          </div>
          {nuclei?.status === "missing" && (
            <p className="text-sm text-amber-200">
              Nuclei is not installed. Load the lab fixture to continue, or install
              ProjectDiscovery Nuclei and retry.
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Security Onion</CardTitle>
          <CardDescription>
            Read-only event query against the mock Connect API, or a live manager if credentials are set.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            disabled={Boolean(busy)}
            onClick={() =>
              void post(`/api/engagements/${params.id}/sensors/security-onion`, {}, "Security Onion query")
            }
          >
            {busy === "Security Onion query" ? "Querying…" : "Query alerts"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>OpenAnt</CardTitle>
          <CardDescription>
            Ingest an existing report. SenseReady will not run OpenAnt verify or dynamic-test stages.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            disabled={Boolean(busy)}
            onClick={() =>
              void post(
                `/api/engagements/${params.id}/sensors/openant`,
                { fixture: true },
                "OpenAnt ingest",
              )
            }
          >
            {busy === "OpenAnt ingest" ? "Ingesting…" : "Ingest lab report"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>CISA SCuBA</CardTitle>
          <CardDescription>
            Ingest a ScubaGear (M365) ScubaResults.json. Failing SHALL/SHOULD baseline policies become
            control gaps. SenseReady does not assess a live tenant.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            disabled={Boolean(busy)}
            onClick={() =>
              void post(
                `/api/engagements/${params.id}/sensors/scuba`,
                { fixture: true },
                "SCuBA ingest",
              )
            }
          >
            {busy === "SCuBA ingest" ? "Ingesting…" : "Ingest lab report"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Purple Knight (Active Directory)</CardTitle>
          <CardDescription>
            Ingest a Semperis Purple Knight indicator export (CSV/JSON). Failed AD / Entra ID indicators
            of exposure and compromise become control gaps. SenseReady does not query a live directory.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            disabled={Boolean(busy)}
            onClick={() =>
              void post(
                `/api/engagements/${params.id}/sensors/purple-knight`,
                { fixture: true },
                "Purple Knight ingest",
              )
            }
          >
            {busy === "Purple Knight ingest" ? "Ingesting…" : "Ingest lab report"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Forest Druid (Tier 0 attack paths)</CardTitle>
          <CardDescription>
            Ingest a Semperis Forest Druid export (CSV/JSON). Non-Tier 0 principals with
            privilege-escalation paths into Tier 0 become control gaps. SenseReady does not query a live directory.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            disabled={Boolean(busy)}
            onClick={() =>
              void post(
                `/api/engagements/${params.id}/sensors/forest-druid`,
                { fixture: true },
                "Forest Druid ingest",
              )
            }
          >
            {busy === "Forest Druid ingest" ? "Ingesting…" : "Ingest lab report"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>External scanner JSON</CardTitle>
          <CardDescription>
            Paste Nuclei JSONL, nmap-style host lists, or {"{ tool, findings[] }"}. No live pentest runner is attached.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          <Textarea
            value={externalJson}
            onChange={(event) => setExternalJson(event.target.value)}
            placeholder='{"tool":"nmap","findings":[{"title":"Open HTTP","severity":"info","asset":"localhost","description":"Port 30080","tags":["inventory"]}]}'
          />
          <Button
            variant="secondary"
            disabled={Boolean(busy) || !externalJson.trim()}
            onClick={() => {
              let payload: unknown = externalJson;
              try {
                payload = JSON.parse(externalJson);
              } catch {
                payload = externalJson;
              }
              void post(
                `/api/engagements/${params.id}/sensors/external`,
                { payload },
                "External ingest",
              );
            }}
          >
            Ingest JSON
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recent runs</CardTitle>
        </CardHeader>
        <CardContent>
          {data.runs.length === 0 ? (
            <p className="text-sm text-zinc-500">No sensor runs yet.</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {data.runs.slice(0, 8).map((run) => (
                <li key={run.id} className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={run.status} />
                  <span className="text-zinc-200">{run.sensor}</span>
                  <span className="text-zinc-500">{run.findingCount} findings</span>
                  <span className="text-zinc-500">{run.message}</span>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
