const SECRET_KEY = /^(authorization|cookie|set-cookie|password|passwd|secret|api[_-]?key|token|access_token|refresh_token|client_secret)$/i;

export function redact(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redact(item));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value)) {
      out[key] = SECRET_KEY.test(key) ? "[redacted]" : redact(nested);
    }
    return out;
  }
  if (typeof value === "string" && /bearer\s+[a-z0-9._\-]+/i.test(value)) {
    return value.replace(/bearer\s+[a-z0-9._\-]+/gi, "Bearer [redacted]");
  }
  return value;
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function newId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
}

export function asStringArray(value: unknown): string[] {
  if (!value) return [];
  if (Array.isArray(value)) {
    return value.map((item) => String(item)).filter(Boolean);
  }
  if (typeof value === "string") {
    return value
      .split(/[,\s]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [String(value)];
}

export function normalizeSeverity(value: unknown): "critical" | "high" | "medium" | "low" | "info" {
  const raw = String(value ?? "info").toLowerCase();
  if (raw === "critical" || raw === "high" || raw === "medium" || raw === "low" || raw === "info") {
    return raw;
  }
  if (raw === "very high" || raw === "severe") return "critical";
  if (raw === "warn" || raw === "warning") return "medium";
  if (raw === "informational") return "info";
  return "info";
}
