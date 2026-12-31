import type { ReactNode } from "react";
import type { Loadable } from "../api";
import type { Label } from "../types";

export function Loaded<T>({
  value,
  children,
}: {
  value: Loadable<T>;
  children: (data: T) => ReactNode;
}) {
  if (value.state === "loading") return <p className="muted">Loading…</p>;
  if (value.state === "error")
    return (
      <p className="error" role="alert">
        {value.status ? `${value.status}: ` : ""}
        {value.error}
      </p>
    );
  return <>{children(value.data)}</>;
}

const LABELS: Record<Label, string> = { 1: "malicious", 0: "normal", [-1]: "unknown" };

/** Label −1 means "not covered by ground truth", never "normal". */
export function LabelBadge({ label }: { label: Label }) {
  return <span className={`badge label-${LABELS[label]}`}>{LABELS[label]}</span>;
}

export function AlertBadge({ alert }: { alert: boolean }) {
  return alert ? <span className="badge alert">alert</span> : <span className="muted">—</span>;
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="stat" title={hint}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
    </div>
  );
}

export function formatTime(ms: number | null | undefined): string {
  const date = new Date(ms ?? Number.NaN);
  // toISOString throws on invalid dates; a bad record must not crash the page.
  if (Number.isNaN(date.getTime())) return "—";
  return date.toISOString().replace("T", " ").replace(/\.000Z$/, "Z");
}

export function formatCount(v: number | null | undefined): string {
  return v === null || v === undefined ? "—" : v.toLocaleString("en-US");
}
