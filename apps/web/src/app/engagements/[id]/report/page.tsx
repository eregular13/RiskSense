"use client";

import { useParams } from "next/navigation";
import { useEffect, useState } from "react";

type Sev = "critical" | "high" | "medium" | "low" | "info";

type Report = {
  generatedAt: string;
  engagement: { id: string; clientName: string; title: string; status: string; authorizedBy: string };
  posture: { score: number; grade: string; summary: string };
  findings: { total: number; bySeverity: Record<string, number>; bySource: Record<string, number> };
  controls: { total: number; gaps: number; partial: number; evidenceOnly: number };
  coverage: {
    evidencedControls: number;
    selfAssertedControls: number;
    blindSpots: number;
    totalControls: number;
    controls: Array<{
      control: string;
      title: string;
      tier: "evidenced" | "self_asserted" | "none";
      sensors: Array<{ id: string; label: string; selfAsserted: boolean }>;
    }>;
  };
  risks: Array<{ id: string; title: string; likelihood: string; impact: string; inherentScore: number }>;
  poamItems: Array<Record<string, unknown>>;
  roadmap: Array<Record<string, unknown>>;
  narrative: string;
};

const SEV_ORDER: Sev[] = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR: Record<Sev, string> = {
  critical: "#b91c1c",
  high: "#c2410c",
  medium: "#a16207",
  low: "#15803d",
  info: "#334155",
};

function gradeColor(grade: string): string {
  if (grade.startsWith("A")) return "#15803d";
  if (grade === "B") return "#4d7c0f";
  if (grade === "C") return "#a16207";
  if (grade === "D") return "#c2410c";
  return "#b91c1c";
}

export default function ReportPage() {
  const params = useParams<{ id: string }>();
  const [data, setData] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/engagements/${params.id}/report`)
      .then(async (r) => {
        const body = await r.json();
        if (!r.ok) throw new Error(body.error || "Failed to load report");
        return body as Report;
      })
      .then((body) => !cancelled && setData(body))
      .catch((err) => !cancelled && setError(err instanceof Error ? err.message : String(err)));
    return () => {
      cancelled = true;
    };
  }, [params.id]);

  if (error) return <p className="text-sm text-red-300">{error}</p>;
  if (!data) return <p className="text-sm text-zinc-400">Generating report…</p>;

  const totalFindings = data.findings.total;
  const slug = data.engagement.clientName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

  function download(filename: string, content: string, mime: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadJson() {
    download(`assessment-${slug}-${data!.engagement.id}.json`, JSON.stringify(data, null, 2), "application/json");
  }

  function downloadPoamCsv() {
    const cols = [
      "poamId",
      "weakness",
      "controlMapping",
      "severity",
      "status",
      "identifiedAt",
      "scheduledCompletionDate",
      "recommendedRemediation",
    ];
    const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const rows = (data!.poamItems as Array<Record<string, unknown>>).map((p) => cols.map((c) => esc(p[c])).join(","));
    download(`poam-${slug}-${data!.engagement.id}.csv`, [cols.join(","), ...rows].join("\n"), "text/csv");
  }

  return (
    <div className="mx-auto w-full max-w-4xl">
      <div className="mb-4 flex items-center justify-between print:hidden">
        <h1 className="text-2xl font-semibold text-zinc-100">Assessment report</h1>
        <div className="flex gap-2">
          <button
            onClick={downloadPoamCsv}
            className="rounded-md border border-zinc-700 px-3 py-2 text-sm font-medium text-zinc-200 hover:bg-zinc-800"
          >
            POA&amp;M CSV
          </button>
          <button
            onClick={downloadJson}
            className="rounded-md border border-zinc-700 px-3 py-2 text-sm font-medium text-zinc-200 hover:bg-zinc-800"
          >
            Download JSON
          </button>
          <button
            onClick={() => window.print()}
            className="rounded-md bg-teal-600 px-3 py-2 text-sm font-medium text-white hover:bg-teal-500"
          >
            Print / Save PDF
          </button>
        </div>
      </div>

      {/* Printable document */}
      <article className="rounded-lg bg-white p-8 text-zinc-900 shadow-lg print:rounded-none print:p-0 print:shadow-none">
        <header className="flex items-start justify-between border-b border-zinc-200 pb-4">
          <div>
            <div className="text-xs font-semibold uppercase tracking-[0.2em] text-teal-700">
              SenseReady security assessment
            </div>
            <h2 className="mt-1 text-2xl font-bold">{data.engagement.clientName}</h2>
            <p className="text-sm text-zinc-600">{data.engagement.title}</p>
          </div>
          <div className="text-right text-xs text-zinc-500">
            <div>Generated {new Date(data.generatedAt).toLocaleString()}</div>
            <div>Authorized by {data.engagement.authorizedBy || "—"}</div>
            <div>Status: {data.engagement.status}</div>
          </div>
        </header>

        {/* Executive summary */}
        <section className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-[auto_1fr]">
          <div
            className="flex h-32 w-32 flex-col items-center justify-center rounded-full text-white"
            style={{ backgroundColor: gradeColor(data.posture.grade) }}
          >
            <div className="text-4xl font-bold">{data.posture.score}</div>
            <div className="text-sm">Grade {data.posture.grade}</div>
          </div>
          <div>
            <h3 className="text-lg font-semibold">Executive summary</h3>
            <p className="mt-1 text-sm text-zinc-700">{data.narrative}</p>
            <p className="mt-2 text-sm text-zinc-700">
              Overall security posture is <strong>{data.posture.score}/100 (grade {data.posture.grade})</strong>.{" "}
              {data.posture.summary} {totalFindings} normalized finding(s) were assessed across{" "}
              {Object.keys(data.findings.bySource).length} sensor source(s), mapped to CIS Controls v8.1, NIST CSF 2.0,
              and ISO/IEC 27001:2022.
            </p>
          </div>
        </section>

        {/* Metrics */}
        <section className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            { label: "Findings", value: totalFindings },
            { label: "Control-area gaps", value: data.controls.gaps },
            { label: "Risks", value: data.risks.length },
            { label: "POA&M items", value: data.poamItems.length },
          ].map((m) => (
            <div key={m.label} className="rounded-md border border-zinc-200 p-3">
              <div className="text-2xl font-bold">{m.value}</div>
              <div className="text-xs text-zinc-500">{m.label}</div>
            </div>
          ))}
        </section>
        <p className="mt-2 text-[11px] text-zinc-400">
          Control-area gaps count finding-derived control areas (ISO/CIS/NIST mappings), which are distinct from the 18
          CIS Controls v8.1 tracked under Coverage below.
        </p>

        {/* Findings by severity */}
        <section className="mt-6">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-zinc-500">Findings by severity</h3>
          <div className="mt-2 space-y-1">
            {SEV_ORDER.map((sev) => {
              const count = data.findings.bySeverity[sev] ?? 0;
              const pct = totalFindings ? Math.round((count / totalFindings) * 100) : 0;
              return (
                <div key={sev} className="flex items-center gap-2 text-sm">
                  <span className="w-16 capitalize text-zinc-600">{sev}</span>
                  <div className="h-3 flex-1 overflow-hidden rounded bg-zinc-100">
                    <div className="h-full" style={{ width: `${pct}%`, backgroundColor: SEV_COLOR[sev] }} />
                  </div>
                  <span className="w-8 text-right tabular-nums text-zinc-700">{count}</span>
                </div>
              );
            })}
          </div>
        </section>

        {/* Findings by source */}
        <section className="mt-6">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-zinc-500">Findings by source</h3>
          <div className="mt-2 flex flex-wrap gap-2 text-sm">
            {Object.entries(data.findings.bySource)
              .sort((a, b) => b[1] - a[1])
              .map(([source, count]) => (
                <span key={source} className="rounded border border-zinc-200 px-2 py-1">
                  <span className="font-mono text-xs text-zinc-500">{source}</span>{" "}
                  <strong className="tabular-nums">{count}</strong>
                </span>
              ))}
          </div>
        </section>

        {/* CIS coverage */}
        <section className="mt-6">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-zinc-500">
            CIS Controls v8.1 coverage (this engagement)
          </h3>
          <div className="mt-2 flex flex-wrap gap-4 text-sm">
            <span className="rounded bg-teal-50 px-2 py-1 text-teal-800">
              Evidenced: <strong>{data.coverage.evidencedControls}</strong>
            </span>
            <span className="rounded bg-amber-50 px-2 py-1 text-amber-800">
              Self-asserted: <strong>{data.coverage.selfAssertedControls}</strong>
            </span>
            <span className="rounded bg-red-50 px-2 py-1 text-red-800">
              Not assessed: <strong>{data.coverage.blindSpots}</strong>
            </span>
            <span className="text-zinc-500">of {data.coverage.totalControls} controls</span>
          </div>

          {/* Per-CIS-control status */}
          <div className="mt-3 grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-2">
            {data.coverage.controls.map((c) => {
              const label =
                c.tier === "evidenced" ? "Evidenced" : c.tier === "self_asserted" ? "Self-asserted" : "Not assessed";
              const color =
                c.tier === "evidenced"
                  ? "bg-teal-500"
                  : c.tier === "self_asserted"
                    ? "bg-amber-500"
                    : "bg-zinc-300";
              const sensors = c.sensors.map((s) => s.label).join(", ");
              return (
                <div key={c.control} className="flex items-center gap-2 border-b border-zinc-100 py-1 text-sm">
                  <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${color}`} />
                  <span className="w-6 shrink-0 font-mono text-xs text-zinc-400">{c.control}</span>
                  <span className="flex-1 truncate text-zinc-700" title={c.title}>
                    {c.title}
                  </span>
                  <span className="shrink-0 text-xs text-zinc-500">{sensors ? `${label} · ${sensors}` : label}</span>
                </div>
              );
            })}
          </div>
        </section>

        {/* Risk register */}
        {data.risks.length > 0 && (
          <section className="mt-6">
            <h3 className="text-sm font-semibold uppercase tracking-wide text-zinc-500">Risk register (top)</h3>
            <table className="mt-2 w-full border-collapse text-sm">
              <thead>
                <tr className="border-b border-zinc-200 text-left text-xs text-zinc-500">
                  <th className="py-1 pr-2">ID</th>
                  <th className="py-1 pr-2">Risk</th>
                  <th className="py-1 pr-2">Likelihood</th>
                  <th className="py-1 pr-2">Impact</th>
                  <th className="py-1 pr-2 text-right">Score</th>
                </tr>
              </thead>
              <tbody>
                {data.risks.slice(0, 10).map((r) => (
                  <tr key={r.id} className="border-b border-zinc-100 align-top">
                    <td className="py-1 pr-2 font-mono text-xs text-zinc-500">{r.id}</td>
                    <td className="py-1 pr-2">{r.title}</td>
                    <td className="py-1 pr-2 text-zinc-600">{r.likelihood}</td>
                    <td className="py-1 pr-2 text-zinc-600">{r.impact}</td>
                    <td className="py-1 pr-2 text-right font-semibold tabular-nums">{r.inherentScore}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        {/* Remediation roadmap / POA&M */}
        {data.roadmap.length > 0 && (
          <section className="mt-6">
            <h3 className="text-sm font-semibold uppercase tracking-wide text-zinc-500">
              Remediation roadmap (POA&amp;M)
            </h3>
            <table className="mt-2 w-full border-collapse text-sm">
              <thead>
                <tr className="border-b border-zinc-200 text-left text-xs text-zinc-500">
                  <th className="py-1 pr-2">Weakness</th>
                  <th className="py-1 pr-2">Control</th>
                  <th className="py-1 pr-2">Severity</th>
                  <th className="py-1 pr-2">Due</th>
                </tr>
              </thead>
              <tbody>
                {data.roadmap.slice(0, 15).map((p, i) => (
                  <tr key={String(p.poamId ?? i)} className="border-b border-zinc-100 align-top">
                    <td className="py-1 pr-2">{String(p.weakness)}</td>
                    <td className="py-1 pr-2 font-mono text-xs text-zinc-500">{String(p.controlMapping)}</td>
                    <td className="py-1 pr-2 capitalize">{String(p.severity)}</td>
                    <td className="py-1 pr-2 tabular-nums text-zinc-600">{String(p.scheduledCompletionDate)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        <footer className="mt-8 border-t border-zinc-200 pt-3 text-[11px] text-zinc-400">
          Generated by SenseReady. Findings are normalized sensor evidence mapped to CIS v8.1 / NIST CSF 2.0 / ISO
          27001:2022. Self-asserted controls reflect questionnaire responses, not independent evidence. This report
          supports, and does not replace, human review before submission to Risk Ready.
        </footer>
      </article>
    </div>
  );
}
