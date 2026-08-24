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

/** Strip a leading UTF-8 byte-order mark (common in Windows/PowerShell exports). */
export function stripBom(text: string): string {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/**
 * Build a case-insensitive field accessor over a record with lowercased keys.
 * Returns the first non-empty value among the provided aliases.
 */
export function fieldGetter(record: Record<string, string>): (...keys: string[]) => string {
  return (...keys: string[]) => {
    for (const key of keys) {
      const value = record[key.toLowerCase()];
      if (value !== undefined && value !== "") return value;
    }
    return "";
  };
}

/** Minimal RFC 4180 CSV tokenizer (quoted fields, "" escaping, embedded commas/newlines). */
export function parseCsvRows(text: string): string[][] {
  const normalized = stripBom(text).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rows: string[][] = [];
  let field = "";
  let row: string[] = [];
  let inQuotes = false;
  const pushField = () => {
    row.push(field);
    field = "";
  };
  const pushRow = () => {
    pushField();
    rows.push(row);
    row = [];
  };

  for (let i = 0; i < normalized.length; i += 1) {
    const char = normalized[i];
    if (inQuotes) {
      if (char === '"') {
        if (normalized[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += char;
      }
    } else if (char === '"') {
      inQuotes = true;
    } else if (char === ",") {
      pushField();
    } else if (char === "\n") {
      pushRow();
    } else {
      field += char;
    }
  }
  if (field !== "" || row.length) pushRow();
  return rows;
}

/**
 * Parse CSV into records keyed by lowercased header. When `headerHints` are
 * given, leading preamble/title rows (common in Excel/tool exports) are skipped
 * until a row containing one of the hint column names is found.
 */
export function parseCsvRecords(
  text: string,
  options?: { headerHints?: string[] },
): Record<string, string>[] {
  const rows = parseCsvRows(text).filter((cells) => cells.some((cell) => cell.trim() !== ""));
  if (!rows.length) return [];
  const headerIndex = findHeaderIndex(rows, options?.headerHints);
  const headers = rows[headerIndex]!.map((header) => header.trim().toLowerCase());
  return rows.slice(headerIndex + 1).map((cells) => {
    const record: Record<string, string> = {};
    headers.forEach((header, index) => {
      record[header] = (cells[index] ?? "").trim();
    });
    return record;
  });
}

function findHeaderIndex(rows: string[][], hints?: string[]): number {
  if (hints && hints.length) {
    const wanted = hints.map((hint) => hint.toLowerCase());
    for (let i = 0; i < rows.length; i += 1) {
      const cells = rows[i]!.map((cell) => cell.trim().toLowerCase());
      if (wanted.some((hint) => cells.includes(hint))) return i;
    }
  }
  return 0;
}

/**
 * Parse a JSON document (array, or object holding an array under one of
 * `arrayKeys`) into records. Nested objects/arrays are flattened into dotted,
 * lowercased keys (e.g. `finding_info.title`, `resources.0.uid`, `cloud.provider`)
 * so real nested exports (Prowler OCSF, etc.) are addressable, not stringified to
 * `[object Object]`.
 */
export function parseJsonRecords(raw: string, arrayKeys: string[]): Record<string, string>[] {
  const text = stripBom(raw.trim());
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // Newline-delimited JSON (subfinder -oJ, httpx -json, shodan download/parse).
    const rows = text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .flatMap((line) => {
        try {
          return [JSON.parse(line)];
        } catch {
          return [];
        }
      });
    if (!rows.length) throw new Error("Input is not valid JSON or JSONL.");
    parsed = rows;
  }
  const rows = Array.isArray(parsed) ? parsed : extractJsonArray(parsed, arrayKeys);
  return rows
    .filter((row): row is Record<string, unknown> => Boolean(row) && typeof row === "object")
    .map((row) => flattenRecord(row));
}

function flattenRecord(obj: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  const setIfEmpty = (key: string, value: string) => {
    if (out[key] === undefined || out[key] === "") out[key] = value;
  };

  const walk = (value: unknown, prefix: string, depth: number): void => {
    if (value === null || value === undefined) {
      setIfEmpty(prefix, "");
      return;
    }
    if (Array.isArray(value)) {
      const scalars = value.every((item) => item === null || typeof item !== "object");
      if (scalars) {
        setIfEmpty(prefix, value.map((item) => String(item ?? "")).join(", "));
      } else if (depth < 4) {
        value.slice(0, 5).forEach((item, index) => walk(item, `${prefix}.${index}`, depth + 1));
        // Expose the first element's fields under the bare prefix for convenience.
        if (value[0] && typeof value[0] === "object") walk(value[0], prefix, depth + 1);
      }
      return;
    }
    if (typeof value === "object") {
      if (depth >= 4) {
        setIfEmpty(prefix, JSON.stringify(value));
        return;
      }
      for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
        const next = prefix ? `${prefix}.${key.toLowerCase()}` : key.toLowerCase();
        walk(nested, next, depth + 1);
      }
      return;
    }
    setIfEmpty(prefix, String(value));
  };

  for (const [key, value] of Object.entries(obj)) walk(value, key.toLowerCase(), 0);
  return out;
}

function extractJsonArray(parsed: unknown, arrayKeys: string[]): unknown[] {
  if (!parsed || typeof parsed !== "object") return [];
  const obj = parsed as Record<string, unknown>;
  for (const key of arrayKeys) {
    if (Array.isArray(obj[key])) return obj[key] as unknown[];
  }
  return [];
}
