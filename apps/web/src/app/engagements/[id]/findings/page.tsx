"use client";

import { useMemo, useState } from "react";
import { useParams } from "next/navigation";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { SeverityBadge } from "@/components/severity-badge";
import { useOverview } from "@/lib/use-overview";

export default function FindingsPage() {
  const params = useParams<{ id: string }>();
  const { data, error, loading } = useOverview(params.id);
  const [query, setQuery] = useState("");
  const [source, setSource] = useState("all");

  const findings = useMemo(() => {
    return (data?.findings ?? []).filter((finding) => {
      if (source !== "all" && finding.source !== source) return false;
      if (!query.trim()) return true;
      const blob = `${finding.title} ${finding.description} ${finding.asset} ${finding.cwe.join(" ")}`.toLowerCase();
      return blob.includes(query.toLowerCase());
    });
  }, [data, query, source]);

  if (loading) return <p className="text-sm text-zinc-400">Loading findings…</p>;
  if (error || !data) return <p className="text-sm text-red-300">{error || "Not found"}</p>;

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold">Findings</h1>
        <p className="mt-1 text-sm text-zinc-400">
          {data.findings.length} normalized record(s) from scoped sensors. Secrets in raw evidence are redacted.
        </p>
      </div>
      <div className="flex flex-col gap-3 sm:flex-row">
        <Input
          placeholder="Filter by title, asset, or CWE"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <select
          className="h-10 rounded-md border border-zinc-700 bg-zinc-950 px-3 text-sm"
          value={source}
          onChange={(event) => setSource(event.target.value)}
        >
          <option value="all">All sources</option>
          <option value="nuclei">Nuclei</option>
          <option value="security_onion">Security Onion</option>
          <option value="openant">OpenAnt</option>
          <option value="external">External</option>
        </select>
      </div>

      {data.findings.length === 0 && (
        <Card>
          <CardHeader>
            <CardTitle>No findings yet</CardTitle>
            <CardDescription>
              Collect telemetry first. If Nuclei is missing, load the lab fixture on the Collect page.
            </CardDescription>
          </CardHeader>
        </Card>
      )}

      {data.findings.length > 0 && findings.length === 0 && (
        <p className="text-sm text-zinc-500">No findings match this filter.</p>
      )}

      <div className="grid gap-3">
        {findings.map((finding) => (
          <Card key={finding.id}>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <CardTitle>{finding.title}</CardTitle>
                  <CardDescription>
                    {finding.source} · {finding.asset}
                  </CardDescription>
                </div>
                <SeverityBadge severity={finding.severity} />
              </div>
            </CardHeader>
            <CardContent className="space-y-2 text-sm text-zinc-300">
              <p>{finding.description}</p>
              <div className="flex flex-wrap gap-2 text-xs text-zinc-500">
                {finding.cwe.map((cwe) => (
                  <span key={cwe}>{cwe}</span>
                ))}
                {finding.cve.map((cve) => (
                  <span key={cve}>{cve}</span>
                ))}
                {finding.mappedControls.map((control) => (
                  <span key={`${finding.id}-${control.iso}`}>
                    {control.iso} / {control.cis} / {control.nist}
                  </span>
                ))}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
