import { useCallback, useEffect, useState, type ReactNode } from "react";
import { describeError } from "../services/api";
import { useLiveVersion } from "../auth/LiveEvents";

/** Loads data, reloads when `deps` change and when live events (or the 10 s poll) arrive. */
export function useApi<T>(load: () => Promise<T>, deps: unknown[] = [], live = true) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const version = useLiveVersion();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(load, deps);
  const reload = useCallback(async () => {
    try {
      setData(await run());
      setError(null);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setLoading(false);
    }
  }, [run]);
  useEffect(() => {
    void reload();
  }, [reload, live ? version : 0]); // eslint-disable-line react-hooks/exhaustive-deps
  return { data, error, loading, reload, setData };
}

export function Page({ title, subtitle, actions, children }: { title: string; subtitle?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-slate-100">{title}</h1>
          {subtitle && <p className="mt-1 max-w-3xl text-sm text-slate-400">{subtitle}</p>}
        </div>
        {actions}
      </div>
      {children}
    </div>
  );
}

export function Card({ title, children, className = "" }: { title?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-xl border border-slate-800 bg-slate-900/60 p-4 ${className}`}>
      {title && <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-400">{title}</h2>}
      {children}
    </section>
  );
}

const TONES: Record<string, string> = {
  green: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  red: "bg-red-500/15 text-red-300 ring-red-500/30",
  amber: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  blue: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  violet: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
  slate: "bg-slate-500/15 text-slate-300 ring-slate-500/30",
};

export function Badge({ tone = "slate", children }: { tone?: keyof typeof TONES | string; children: ReactNode }) {
  return <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ${TONES[tone] ?? TONES.slate}`}>{children}</span>;
}

const SEVERITY_TONE: Record<string, string> = { low: "blue", medium: "amber", high: "red", critical: "violet" };
export function SeverityBadge({ value }: { value?: string | null }) {
  return value ? <Badge tone={SEVERITY_TONE[value] ?? "slate"}>{value}</Badge> : <Badge>none</Badge>;
}

const MODE_TONE: Record<string, string> = { live: "green", uploaded: "blue", historical: "slate", demo: "amber", mock: "amber", cached: "slate" };
/** Data-mode label: every event, intel result and number says where it came from (design). */
export function ModeBadge({ mode }: { mode?: string | null }) {
  return <Badge tone={MODE_TONE[mode ?? ""] ?? "slate"}>{mode ?? "unknown mode"}</Badge>;
}

export function StatusBadge({ value }: { value?: string | null }) {
  const v = value ?? "unknown";
  const tone = /succeeded|completed|ok|executed|approved|resolved|closed|stored/.test(v) ? "green"
    : /failed|refused|rejected|invalid|unavailable|degraded/.test(v) ? "red"
    : /pending|processing|investigating|deprioritized|skipped|simulated|dry_run/.test(v) ? "amber" : "slate";
  return <Badge tone={tone}>{v.replaceAll("_", " ")}</Badge>;
}

export function ErrorBox({ message }: { message: string | null }) {
  if (!message) return null;
  return <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-200">{message}</div>;
}

export function Notice({ children }: { children: ReactNode }) {
  return <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-sm text-sky-100">{children}</div>;
}

export function Loading({ show }: { show: boolean }) {
  return show ? <p className="text-sm text-slate-400">Loading…</p> : null;
}

export function fmt(value: unknown, digits = 4): string {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "number") return Number.isInteger(value) ? String(value) : value.toFixed(digits).replace(/0+$/, "").replace(/\.$/, "");
  if (typeof value === "boolean") return value ? "yes" : "no";
  return String(value);
}

export function when(value?: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

export type Column<T> = { key: string; header: string; render?: (row: T) => ReactNode };
export function Table<T extends Record<string, unknown>>({ rows, columns, empty = "Nothing to show yet.", onRow }:
  { rows: T[] | null | undefined; columns: Column<T>[]; empty?: string; onRow?: (row: T) => void }) {
  if (!rows || rows.length === 0) return <p className="text-sm text-slate-500">{empty}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-500">
          <tr>{columns.map((c) => <th key={c.key} className="px-2 py-2 font-medium">{c.header}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {rows.map((row, i) => (
            <tr key={String(row.id ?? i)} onClick={onRow ? () => onRow(row) : undefined}
                className={onRow ? "cursor-pointer hover:bg-slate-800/50" : ""}>
              {columns.map((c) => <td key={c.key} className="px-2 py-2 align-top text-slate-200">{c.render ? c.render(row) : fmt(row[c.key])}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** The five measures, always under separate labels and never merged into one number (design). */
export function Measures({ trust, coverage, detection, severity }: { trust?: number | null; coverage?: number | null; detection?: number | null; severity?: string | null }) {
  const items: [string, ReactNode][] = [
    ["Trust score", fmt(trust, 2)], ["Coverage", fmt(coverage, 2)], ["Confidence", "Not yet quantified"],
    ["Detection confidence", fmt(detection)], ["Severity", <SeverityBadge key="s" value={severity} />],
  ];
  return (
    <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
      {items.map(([label, value]) => (
        <div key={label} className="rounded-lg bg-slate-800/60 p-3">
          <dt className="text-xs text-slate-400">{label}</dt>
          <dd className="mt-1 text-lg font-semibold text-slate-100">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="text-xs uppercase tracking-wide text-slate-400">{label}</div>
      <div className="mt-1 text-2xl font-semibold text-slate-100">{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  );
}

/** Horizontal bar chart in plain SVG (no chart library). */
export function Bars({ data, empty = "No data yet." }: { data: Record<string, number> | null | undefined; empty?: string }) {
  const entries = Object.entries(data ?? {}).filter(([, v]) => v > 0);
  if (entries.length === 0) return <p className="text-sm text-slate-500">{empty}</p>;
  const max = Math.max(...entries.map(([, v]) => v));
  return (
    <svg role="img" aria-label="bar chart" viewBox={`0 0 320 ${entries.length * 26}`} className="w-full">
      {entries.map(([label, value], i) => (
        <g key={label} transform={`translate(0 ${i * 26})`}>
          <text x="0" y="16" className="fill-slate-300 text-[11px]">{label.replaceAll("_", " ")}</text>
          <rect x="120" y="5" height="14" rx="3" width={Math.max(2, (value / max) * 170)} className="fill-sky-500/70" />
          <text x={126 + (value / max) * 170} y="16" className="fill-slate-200 text-[11px]">{value}</text>
        </g>
      ))}
    </svg>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1 text-sm">
      <span className="text-slate-400">{label}</span>
      {children}
    </label>
  );
}

export const inputClass = "rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none";

export function Button({ children, onClick, disabled, tone = "primary", type = "button", title }:
  { children: ReactNode; onClick?: () => void; disabled?: boolean; tone?: "primary" | "secondary" | "danger"; type?: "button" | "submit"; title?: string }) {
  const tones = {
    primary: "bg-sky-600 hover:bg-sky-500 text-white",
    secondary: "bg-slate-800 hover:bg-slate-700 text-slate-100",
    danger: "bg-red-700 hover:bg-red-600 text-white",
  };
  return (
    <button type={type} onClick={onClick} disabled={disabled} title={title}
            className={`rounded-md px-3 py-2 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-40 ${tones[tone]}`}>
      {children}
    </button>
  );
}

export function Json({ value }: { value: unknown }) {
  return <pre className="max-h-96 overflow-auto rounded-lg bg-slate-950 p-3 text-xs text-slate-300">{JSON.stringify(value, null, 2)}</pre>;
}
