import type { Histogram } from "../types";
import { formatScore } from "../format";

const W = 360;
const H = 220;
const M = { l: 36, r: 12, t: 14, b: 30 };

const SERIES = [
  { key: "normal", label: "normal" },
  { key: "malicious", label: "malicious" },
  { key: "unknown", label: "unknown (−1)" },
] as const;

const sum = (a: number[]) => a.reduce((s, v) => s + v, 0);

export function ScoreHistogram({ histogram }: { histogram: Histogram }) {
  const { edges, counts, threshold } = histogram;
  const excluded = histogram.degraded_excluded ?? 0;
  const note = excluded > 0 && (
    <p className="muted">{excluded} target(s) in degraded windows are not shown, as in the metrics.</p>
  );
  if (edges.length === 0)
    return (
      <>
        <p className="muted">No scored target observations</p>
        {note}
      </>
    );

  const lo = edges[0] ?? 0;
  const hi = edges[edges.length - 1] ?? lo;
  const span = hi - lo;
  const max = Math.max(0, ...SERIES.flatMap((s) => counts[s.key])) || 1;
  const sx = (v: number) => M.l + (span > 0 ? (v - lo) / span : 0) * (W - M.l - M.r);
  const sy = (c: number) => H - M.b - (c / max) * (H - M.t - M.b);
  const showThreshold = threshold !== null && threshold >= lo && threshold <= hi;

  return (
    <figure>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Score histogram">
        <line className="axis" x1={M.l} y1={sy(0)} x2={W - M.r} y2={sy(0)} stroke="currentColor" />
        <line className="axis" x1={M.l} y1={sy(0)} x2={M.l} y2={M.t} stroke="currentColor" />
        <text x={M.l - 4} y={sy(0) + 3} textAnchor="end" fontSize="10">0</text>
        <text x={M.l - 4} y={sy(max) + 3} textAnchor="end" fontSize="10">{max}</text>
        {SERIES.map(({ key }) => (
          <g key={key} className={`series-${key}`} fillOpacity="0.45">
            {counts[key].map((c, i) => {
              const x0 = sx(edges[i] ?? lo);
              const x1 = sx(edges[i + 1] ?? hi);
              return c > 0 ? (
                <rect key={i} x={x0} y={sy(c)} width={Math.max(x1 - x0, 0)} height={sy(0) - sy(c)} />
              ) : null;
            })}
          </g>
        ))}
        {showThreshold && (
          <g>
            <line className="threshold-line" x1={sx(threshold)} y1={M.t} x2={sx(threshold)} y2={sy(0)} stroke="currentColor" strokeDasharray="4 3" />
            <text
              x={sx(threshold) > (M.l + W - M.r) / 2 ? sx(threshold) - 4 : sx(threshold) + 4}
              y={M.t + 10}
              textAnchor={sx(threshold) > (M.l + W - M.r) / 2 ? "end" : "start"}
              fontSize="10"
            >
              threshold
            </text>
          </g>
        )}
        <text x={M.l} y={H - 12} textAnchor="start" fontSize="10">{formatScore(lo)}</text>
        <text x={W - M.r} y={H - 12} textAnchor="end" fontSize="10">{formatScore(hi)}</text>
      </svg>
      <figcaption>
        <ul className="legend">
          {SERIES.map(({ key, label }) => (
            <li key={key} className={`series-${key}`}>
              {label} {sum(counts[key])}
            </li>
          ))}
        </ul>
        {note}
      </figcaption>
    </figure>
  );
}
