"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusBadge } from "@/components/severity-badge";
import { useOverview } from "@/lib/use-overview";

export default function EngagementOverviewPage() {
  const params = useParams<{ id: string }>();
  const { data, error, loading } = useOverview(params.id);

  if (loading) return <p className="text-sm text-zinc-400">Loading engagement…</p>;
  if (error || !data) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Could not load engagement</CardTitle>
          <CardDescription>{error || "Not found"}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const { engagement, findings, sensors, plan, posture } = data;
  const authorized = engagement.authorization.acknowledged;
  const gradeColor =
    !posture ? "text-zinc-400"
    : posture.grade.startsWith("A") ? "text-emerald-400"
    : posture.grade === "B" ? "text-lime-400"
    : posture.grade === "C" ? "text-amber-400"
    : posture.grade === "D" ? "text-orange-400"
    : "text-red-400";

  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <div className="text-xs uppercase tracking-wide text-teal-400">{engagement.clientName}</div>
          <h1 className="text-2xl font-semibold">{engagement.title}</h1>
          <p className="mt-1 text-sm text-zinc-400">{engagement.notes || "No internal notes."}</p>
        </div>
        <StatusBadge status={engagement.status} />
      </div>

      {!authorized && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-sm text-amber-100">
          Authorization is incomplete. Sensors are blocked until rules of engagement are recorded.
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader>
            <CardTitle>Posture</CardTitle>
            <CardDescription>Overall score / grade</CardDescription>
          </CardHeader>
          <CardContent>
            <div className={`text-3xl font-semibold ${gradeColor}`}>
              {posture ? `${posture.score}` : "—"}
              {posture && <span className="ml-1 text-lg">/ {posture.grade}</span>}
            </div>
            <p className="mt-1 text-xs text-zinc-500">
              {posture ? posture.summary : "Generate a GRC plan to score posture."}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Findings</CardTitle>
            <CardDescription>Normalized sensor records</CardDescription>
          </CardHeader>
          <CardContent className="text-3xl font-semibold">{findings.length}</CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Control gaps</CardTitle>
            <CardDescription>High/critical mapped controls</CardDescription>
          </CardHeader>
          <CardContent className="text-3xl font-semibold">{plan?.summary.gapCount ?? "—"}</CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Sensors</CardTitle>
            <CardDescription>Ready / mock / missing</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {sensors.map((sensor) => (
              <StatusBadge key={sensor.id} status={sensor.status} />
            ))}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Authorization</CardTitle>
          <CardDescription>
            {authorized
              ? `Recorded by ${engagement.authorization.authorizedBy} on ${new Date(engagement.authorization.authorizedAt).toLocaleString()}`
              : "Not yet acknowledged"}
          </CardDescription>
        </CardHeader>
        <CardContent className="whitespace-pre-wrap text-sm text-zinc-300">
          {engagement.authorization.roeNotes || "No ROE notes."}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Scope allowlist</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-4 text-sm md:grid-cols-3">
          <div>
            <div className="text-zinc-500">Hosts</div>
            <ul className="mt-1 space-y-1">
              {engagement.scope.hosts.length ? engagement.scope.hosts.map((host) => <li key={host}>{host}</li>) : <li className="text-zinc-500">None</li>}
            </ul>
          </div>
          <div>
            <div className="text-zinc-500">CIDRs</div>
            <ul className="mt-1 space-y-1">
              {engagement.scope.cidrs.length ? engagement.scope.cidrs.map((cidr) => <li key={cidr}>{cidr}</li>) : <li className="text-zinc-500">None</li>}
            </ul>
          </div>
          <div>
            <div className="text-zinc-500">Repo / report paths</div>
            <ul className="mt-1 space-y-1 break-all">
              {engagement.scope.repoPaths.length
                ? engagement.scope.repoPaths.map((repo) => <li key={repo}>{repo}</li>)
                : <li className="text-zinc-500">None</li>}
            </ul>
          </div>
        </CardContent>
      </Card>

      <div className="flex flex-wrap gap-2">
        <Link href={`/engagements/${engagement.id}/collect`}>
          <Button>Collect telemetry</Button>
        </Link>
        <Link href={`/engagements/${engagement.id}/findings`}>
          <Button variant="secondary">Review findings</Button>
        </Link>
        <Link href={`/engagements/${engagement.id}/report`}>
          <Button variant="secondary">View assessment report</Button>
        </Link>
      </div>
    </div>
  );
}
