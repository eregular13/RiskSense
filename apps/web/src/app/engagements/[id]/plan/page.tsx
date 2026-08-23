"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBadge, StatusBadge } from "@/components/severity-badge";
import { useOverview } from "@/lib/use-overview";

export default function PlanPage() {
  const params = useParams<{ id: string }>();
  const { data, error, loading, reload } = useOverview(params.id);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function generate() {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch(`/api/engagements/${params.id}/plan`, { method: "POST" });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Plan generation failed");
      setMessage(body.plan.narrative);
      await reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  if (loading) return <p className="text-sm text-zinc-400">Loading plan…</p>;
  if (error || !data) return <p className="text-sm text-red-300">{error || "Not found"}</p>;

  const plan = data.plan;

  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold">GRC plan</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Suggested CIS Controls v8, NIST CSF 2.0, and ISO/IEC 27001:2022 treatments from the current findings.
          </p>
        </div>
        <Button onClick={() => void generate()} disabled={busy}>
          {busy ? "Building…" : plan ? "Rebuild plan" : "Generate plan"}
        </Button>
      </div>

      {message && (
        <div className="rounded-lg border border-zinc-700 bg-zinc-900 px-4 py-3 text-sm text-zinc-200">
          {message}
        </div>
      )}

      {!plan && data.findings.length === 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Nothing to map yet</CardTitle>
            <CardDescription>Collect sensor data before generating a control plan.</CardDescription>
          </CardHeader>
        </Card>
      )}

      {plan && (
        <>
          <p className="text-sm leading-6 text-zinc-300">{plan.narrative}</p>
          <div className="grid gap-4 md:grid-cols-4">
            <Card>
              <CardHeader>
                <CardTitle>Findings</CardTitle>
              </CardHeader>
              <CardContent className="text-2xl">{plan.summary.findingCount}</CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Controls</CardTitle>
              </CardHeader>
              <CardContent className="text-2xl">{plan.summary.controlCount}</CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Gaps</CardTitle>
              </CardHeader>
              <CardContent className="text-2xl">{plan.summary.gapCount}</CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Risks</CardTitle>
              </CardHeader>
              <CardContent className="text-2xl">{plan.summary.riskCount}</CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Mapped controls</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3">
              {plan.controls.map((control) => (
                <div key={control.key} className="rounded-lg border border-zinc-800 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge status={control.status} />
                    <SeverityBadge severity={control.highestSeverity} />
                    <span className="font-medium">{control.title}</span>
                  </div>
                  <p className="mt-2 text-xs text-zinc-500">
                    {control.iso} · {control.cis} · {control.nist} · {control.findingCount} finding(s)
                  </p>
                  <p className="mt-2 text-sm text-zinc-300">{control.treatment}</p>
                </div>
              ))}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Suggested risks</CardTitle>
              <CardDescription>Scored on Risk Ready’s 5×5 matrix. Proposals only until you export.</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-3">
              {plan.risks.map((risk) => (
                <div key={risk.id} className="rounded-lg border border-zinc-800 p-3 text-sm">
                  <div className="font-medium">
                    {risk.id} · {risk.title}
                  </div>
                  <p className="mt-1 text-zinc-400">{risk.description}</p>
                  <p className="mt-2 text-xs text-zinc-500">
                    {risk.likelihood} × {risk.impact} = {risk.inherentScore}
                  </p>
                </div>
              ))}
              {plan.risks.length === 0 && (
                <p className="text-sm text-zinc-500">Inventory-only findings did not open a risk.</p>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
