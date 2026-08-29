"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusBadge } from "@/components/severity-badge";
import type { Engagement } from "@senseready/schema";

export default function HomePage() {
  const [engagements, setEngagements] = useState<Engagement[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [seeding, setSeeding] = useState(false);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/engagements")
      .then(async (response) => {
        const body = await response.json();
        if (!response.ok) throw new Error(body.error || "Failed to load engagements");
        return body.engagements as Engagement[];
      })
      .then((list) => {
        if (cancelled) return;
        setEngagements(list);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : String(err));
        setEngagements([]);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function seed() {
    setSeeding(true);
    setError(null);
    try {
      const response = await fetch("/api/seed", { method: "POST" });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Seed failed");
      const list = await fetch("/api/engagements").then((res) => res.json());
      setEngagements(list.engagements);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSeeding(false);
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Client engagements</h1>
          <p className="mt-1 max-w-2xl text-sm text-zinc-400">
            Record authorization, collect scoped telemetry from Security Onion, Nuclei, OpenAnt, CISA
            SCuBA, Purple Knight, and Forest Druid reports, then export a CIS / NIST / ISO control plan
            into Risk Ready.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="secondary" onClick={() => void seed()} disabled={seeding}>
            {seeding ? "Seeding…" : "Load lab engagement"}
          </Button>
          <Link href="/engagements/new">
            <Button>New engagement</Button>
          </Link>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/40 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      {engagements === null && (
        <Card>
          <CardContent className="py-10 text-sm text-zinc-400">Loading engagements…</CardContent>
        </Card>
      )}

      {engagements && engagements.length === 0 && (
        <Card>
          <CardHeader>
            <CardTitle>No engagements yet</CardTitle>
            <CardDescription>
              Create one after the client signs the rules of engagement, or load the ClearStream lab
              to walk through Juice Shop, mock Security Onion, and fixture reports.
            </CardDescription>
          </CardHeader>
        </Card>
      )}

      <div className="grid gap-4">
        {engagements?.map((engagement) => (
          <Link key={engagement.id} href={`/engagements/${engagement.id}`}>
            <Card className="transition hover:border-teal-500/40">
              <CardHeader>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <CardTitle>{engagement.title}</CardTitle>
                    <CardDescription>{engagement.clientName}</CardDescription>
                  </div>
                  <StatusBadge status={engagement.status} />
                </div>
              </CardHeader>
              <CardContent className="text-sm text-zinc-400">
                {engagement.scope.hosts.length} host(s), {engagement.scope.cidrs.length} CIDR(s),{" "}
                {engagement.scope.repoPaths.length} repo path(s). Updated{" "}
                {new Date(engagement.updatedAt).toLocaleString()}.
              </CardContent>
            </Card>
          </Link>
        ))}
      </div>
    </div>
  );
}
