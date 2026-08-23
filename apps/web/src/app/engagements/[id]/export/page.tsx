"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusBadge } from "@/components/severity-badge";
import { useOverview } from "@/lib/use-overview";

export default function ExportPage() {
  const params = useParams<{ id: string }>();
  const { data, error, loading, reload } = useOverview(params.id);
  const [busy, setBusy] = useState(false);
  const [bundle, setBundle] = useState<unknown>(null);
  const [message, setMessage] = useState<string | null>(null);

  async function runExport(dryRun: boolean) {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch(`/api/engagements/${params.id}/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dryRun }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Export failed");
      setBundle(body.bundle);
      setMessage(
        dryRun
          ? `Dry-run bundle written to ${body.artifactPath}. Nothing was sent to Risk Ready.`
          : `Live POST attempted. Posted=${body.posted}. Review Risk Ready before approving anything.`,
      );
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  if (loading) return <p className="text-sm text-zinc-400">Loading export tools…</p>;
  if (error || !data) return <p className="text-sm text-red-300">{error || "Not found"}</p>;

  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold">Risk Ready export</h1>
        <p className="mt-1 text-sm text-zinc-400">
          Dry-run is the default. Live POST creates records in Risk Ready but never calls approve endpoints.
          Prefer the bundled MCP proposals (<code>propose_create_risk</code>, <code>propose_create_evidence</code>)
          so a human still clears the queue.
        </p>
      </div>

      {!data.plan && (
        <Card>
          <CardHeader>
            <CardTitle>Generate a plan first</CardTitle>
            <CardDescription>The exporter needs a GRC plan built from current findings.</CardDescription>
          </CardHeader>
        </Card>
      )}

      <div className="flex flex-wrap gap-2">
        <Button disabled={busy || !data.plan} onClick={() => void runExport(true)}>
          {busy ? "Working…" : "Dry-run bundle"}
        </Button>
        <Button
          variant="secondary"
          disabled={busy || !data.plan}
          onClick={() => void runExport(false)}
        >
          Live POST (no auto-approve)
        </Button>
      </div>

      {message && (
        <div className="rounded-lg border border-zinc-700 bg-zinc-900 px-4 py-3 text-sm text-zinc-200">
          {message}
        </div>
      )}

      {data.exports.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Previous exports</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {data.exports.map((item) => (
              <div key={item.id} className="flex flex-wrap items-center gap-2">
                <StatusBadge status={item.status} />
                <span>{new Date(item.createdAt).toLocaleString()}</span>
                <span className="text-zinc-500">{item.dryRun ? "dry-run" : "live"}</span>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {bundle != null && (
        <Card>
          <CardHeader>
            <CardTitle>Bundle preview</CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="max-h-[480px] overflow-auto rounded-md bg-zinc-950 p-3 text-xs text-zinc-300">
              {JSON.stringify(bundle, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
