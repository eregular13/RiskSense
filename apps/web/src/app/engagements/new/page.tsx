"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Textarea } from "@/components/ui/input";

function splitList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export default function NewEngagementPage() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [form, setForm] = useState({
    clientName: "",
    title: "",
    authorizedBy: "",
    roeNotes: "",
    acknowledged: false,
    hosts: "localhost\n127.0.0.1",
    cidrs: "",
    repoPaths: "",
  });

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const response = await fetch("/api/engagements", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          clientName: form.clientName,
          title: form.title,
          authorization: {
            authorizedBy: form.authorizedBy,
            roeNotes: form.roeNotes,
            acknowledged: form.acknowledged,
            authorizedAt: form.acknowledged ? new Date().toISOString() : "",
          },
          scope: {
            hosts: splitList(form.hosts),
            cidrs: splitList(form.cidrs),
            repoPaths: splitList(form.repoPaths),
          },
        }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Could not create engagement");
      router.push(`/engagements/${body.engagement.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mx-auto w-full max-w-3xl">
      <h1 className="text-2xl font-semibold">New engagement</h1>
      <p className="mt-1 text-sm text-zinc-400">
        Sensors will not run until authorization is acknowledged and at least one host, CIDR, or
        repository path is allowlisted.
      </p>
      <form onSubmit={onSubmit} className="mt-6">
        <Card>
          <CardHeader>
            <CardTitle>Client and authorization</CardTitle>
            <CardDescription>
              Paste the rules of engagement. This is stored with the assessment, not sent to a third party.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="clientName">Client</Label>
              <Input
                id="clientName"
                required
                value={form.clientName}
                onChange={(event) => setForm({ ...form, clientName: event.target.value })}
                placeholder="ClearStream Payments Ltd"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="title">Engagement title</Label>
              <Input
                id="title"
                required
                value={form.title}
                onChange={(event) => setForm({ ...form, title: event.target.value })}
                placeholder="Q3 external + application assessment"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="authorizedBy">Authorized by</Label>
              <Input
                id="authorizedBy"
                value={form.authorizedBy}
                onChange={(event) => setForm({ ...form, authorizedBy: event.target.value })}
                placeholder="Client CISO or engagement letter signatory"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="roe">Rules of engagement</Label>
              <Textarea
                id="roe"
                value={form.roeNotes}
                onChange={(event) => setForm({ ...form, roeNotes: event.target.value })}
                placeholder="In-scope CIDRs, testing window, excluded hosts, and notification contacts."
              />
            </div>
            <label className="flex items-center gap-2 text-sm text-zinc-300">
              <input
                type="checkbox"
                checked={form.acknowledged}
                onChange={(event) => setForm({ ...form, acknowledged: event.target.checked })}
              />
              I confirm this assessment is authorized for the scope below.
            </label>
          </CardContent>
        </Card>

        <Card className="mt-4">
          <CardHeader>
            <CardTitle>Scope allowlist</CardTitle>
            <CardDescription>One host, CIDR, or path per line. Wildcards like *.client.internal are allowed.</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="hosts">Hosts</Label>
              <Textarea
                id="hosts"
                value={form.hosts}
                onChange={(event) => setForm({ ...form, hosts: event.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="cidrs">CIDRs</Label>
              <Textarea
                id="cidrs"
                value={form.cidrs}
                onChange={(event) => setForm({ ...form, cidrs: event.target.value })}
                placeholder="10.8.0.0/24"
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="repos">Repository / report paths</Label>
              <Textarea
                id="repos"
                value={form.repoPaths}
                onChange={(event) => setForm({ ...form, repoPaths: event.target.value })}
                placeholder="/home/consultant/client-app"
              />
            </div>
            {error && <p className="text-sm text-red-300">{error}</p>}
            <div className="flex justify-end gap-2">
              <Button type="submit" disabled={saving}>
                {saving ? "Saving…" : "Create engagement"}
              </Button>
            </div>
          </CardContent>
        </Card>
      </form>
    </div>
  );
}
