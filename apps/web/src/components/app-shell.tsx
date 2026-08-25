"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  ClipboardList,
  FileSearch,
  FileText,
  Radar,
  Shield,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { cn } from "@/lib/utils";

const NAV = [
  { href: "/", label: "Engagements", icon: ClipboardList },
  { href: "/coverage", label: "CIS coverage", icon: ShieldCheck },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  // Standalone routes render without the app chrome (e.g. the login gate).
  if (pathname === "/login") return <>{children}</>;
  const engagementMatch = pathname.match(/^\/engagements\/([^/]+)/);
  const engagementId = engagementMatch?.[1];
  const inEngagement = Boolean(engagementId) && engagementId !== "new";

  const engagementNav = inEngagement
    ? [
        { href: `/engagements/${engagementId}`, label: "Overview", icon: Shield },
        { href: `/engagements/${engagementId}/collect`, label: "Collect", icon: Radar },
        { href: `/engagements/${engagementId}/findings`, label: "Findings", icon: FileSearch },
        { href: `/engagements/${engagementId}/plan`, label: "GRC plan", icon: Activity },
        { href: `/engagements/${engagementId}/report`, label: "Report", icon: FileText },
        { href: `/engagements/${engagementId}/export`, label: "Risk Ready", icon: Upload },
      ]
    : [];

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      <div className="flex min-h-screen">
        <aside className="hidden w-60 shrink-0 border-r border-zinc-800 bg-zinc-950/80 p-4 md:flex md:flex-col print:!hidden">
          <Link href="/" className="mb-8 px-2">
            <div className="text-xs uppercase tracking-[0.2em] text-teal-400">SenseReady</div>
            <div className="text-sm text-zinc-400">Sensors for Risk Ready</div>
          </Link>
          <nav className="flex flex-col gap-1">
            {NAV.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "flex items-center gap-2 rounded-md px-3 py-2 text-sm hover:bg-zinc-900",
                  pathname === item.href && "bg-zinc-900 text-teal-300",
                )}
              >
                <item.icon className="h-4 w-4" />
                {item.label}
              </Link>
            ))}
            {engagementNav.length > 0 && (
              <div className="mt-4 border-t border-zinc-800 pt-4">
                <div className="px-3 pb-2 text-[11px] uppercase tracking-wide text-zinc-500">
                  Engagement
                </div>
                {engagementNav.map((item) => (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={cn(
                      "flex items-center gap-2 rounded-md px-3 py-2 text-sm hover:bg-zinc-900",
                      pathname === item.href && "bg-zinc-900 text-teal-300",
                    )}
                  >
                    <item.icon className="h-4 w-4" />
                    {item.label}
                  </Link>
                ))}
              </div>
            )}
          </nav>
          <p className="mt-auto px-2 text-xs leading-5 text-zinc-500">
            Authorized assessments only. Sensors refuse hosts and repos outside the engagement allowlist.
          </p>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex items-center justify-between border-b border-zinc-800 px-4 py-3 md:hidden print:!hidden">
            <Link href="/" className="text-sm font-semibold text-teal-400">
              SenseReady
            </Link>
            <Link href="/engagements/new" className="text-sm text-zinc-300">
              New
            </Link>
          </header>
          {inEngagement && (
            <nav className="flex gap-1 overflow-x-auto border-b border-zinc-800 px-3 py-2 md:hidden print:!hidden">
              {engagementNav.map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  className={cn(
                    "whitespace-nowrap rounded-full px-3 py-1 text-xs",
                    pathname === item.href ? "bg-zinc-800 text-teal-300" : "text-zinc-400",
                  )}
                >
                  {item.label}
                </Link>
              ))}
            </nav>
          )}
          <main className="flex-1 px-4 py-6 md:px-8">{children}</main>
        </div>
      </div>
    </div>
  );
}
