import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const STYLES: Record<string, string> = {
  critical: "border-red-500/40 bg-red-500/15 text-red-200",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-200",
  medium: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  low: "border-sky-500/40 bg-sky-500/15 text-sky-200",
  info: "border-zinc-500/40 bg-zinc-500/15 text-zinc-300",
};

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge className={cn(STYLES[severity] ?? STYLES.info)}>{severity}</Badge>;
}

export function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    ready: "border-teal-500/40 bg-teal-500/15 text-teal-200",
    mock: "border-amber-500/40 bg-amber-500/15 text-amber-200",
    missing: "border-red-500/40 bg-red-500/15 text-red-200",
    misconfigured: "border-orange-500/40 bg-orange-500/15 text-orange-200",
    error: "border-red-500/40 bg-red-500/15 text-red-200",
    authorized: "border-teal-500/40 bg-teal-500/15 text-teal-200",
    draft: "border-zinc-500/40 bg-zinc-800 text-zinc-300",
    collecting: "border-sky-500/40 bg-sky-500/15 text-sky-200",
    exported: "border-violet-500/40 bg-violet-500/15 text-violet-200",
    gap: "border-red-500/40 bg-red-500/15 text-red-200",
    partial: "border-amber-500/40 bg-amber-500/15 text-amber-200",
    "evidence-only": "border-zinc-500/40 bg-zinc-800 text-zinc-300",
    succeeded: "border-teal-500/40 bg-teal-500/15 text-teal-200",
    failed: "border-red-500/40 bg-red-500/15 text-red-200",
    blocked: "border-orange-500/40 bg-orange-500/15 text-orange-200",
  };
  return <Badge className={styles[status] ?? "border-zinc-700 text-zinc-400"}>{status}</Badge>;
}
