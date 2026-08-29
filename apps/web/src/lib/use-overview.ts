"use client";

import { useCallback, useEffect, useState } from "react";
import type { Engagement, Finding, GrcPlan, SensorHealth, SensorRun, ExportBundle } from "@senseready/schema";

export type Posture = { score: number; grade: string; summary: string };

export type Overview = {
  engagement: Engagement;
  findings: Finding[];
  runs: SensorRun[];
  plan: GrcPlan | null;
  posture: Posture | null;
  exports: Array<{ id: string; dryRun: boolean; status: string; createdAt: string; bundle: ExportBundle }>;
  sensors: SensorHealth[];
};

export function useOverview(id: string) {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const reload = useCallback(async () => {
    try {
      const response = await fetch(`/api/engagements/${id}`);
      const body = await response.json();
      if (!response.ok) throw new Error(body.error || "Failed to load engagement");
      setData(body);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/engagements/${id}`)
      .then(async (response) => {
        const body = await response.json();
        if (!response.ok) throw new Error(body.error || "Failed to load engagement");
        return body as Overview;
      })
      .then((overview) => {
        if (cancelled) return;
        setData(overview);
        setError(null);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : String(err));
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [id]);

  return { data, error, loading, reload };
}
