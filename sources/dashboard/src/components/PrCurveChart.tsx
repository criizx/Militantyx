import type { PrCurve } from "../types";
import { formatRatio, formatScore } from "../format";

const W = 360;
const H = 260;
const M = { l: 44, r: 12, t: 12, b: 38 };
const TICKS = [0, 0.5, 1];

const sx = (r: number) => M.l + r * (W - M.l - M.r);
const sy = (p: number) => H - M.b - p * (H - M.t - M.b);

export function PrCurveChart({ curve }: { curve: PrCurve }) {
  if (curve.reason !== null || curve.points.length === 0) {
    return <p className="muted">{curve.reason}</p>;
  }
  const { positives, negatives, operating_point: op } = curve;
  const total = positives + negatives;
  const baseline = total > 0 ? positives / total : 0;
  // AP = Σ (Rₙ − Rₙ₋₁)·Pₙ: precision on (Rₙ₋₁, Rₙ] is Pₙ, so step vertically first.
  const path = curve.points
    .map((p, i) => (i === 0 ? `M${sx(p.recall)} ${sy(p.precision)}` : `V${sy(p.precision)} H${sx(p.recall)}`))
    .join(" ");
  const ap = curve.average_precision === null ? "AP undefined" : `AP = ${formatRatio(curve.average_precision)}`;

  return (
    <figure>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Precision–recall curve">
        <line className="axis" x1={sx(0)} y1={sy(0)} x2={sx(1)} y2={sy(0)} stroke="currentColor" />
        <line className="axis" x1={sx(0)} y1={sy(0)} x2={sx(0)} y2={sy(1)} stroke="currentColor" />
        {TICKS.map((t) => (
          <g key={t} fontSize="10">
            <text x={sx(t)} y={sy(0) + 14} textAnchor="middle">{t}</text>
            <text x={sx(0) - 6} y={sy(t) + 3} textAnchor="end">{t}</text>
          </g>
        ))}
        <text x={sx(0.5)} y={H - 6} textAnchor="middle" fontSize="11">recall</text>
        <text transform={`translate(12 ${sy(0.5)}) rotate(-90)`} textAnchor="middle" fontSize="11">precision</text>
        <line className="baseline" x1={sx(0)} y1={sy(baseline)} x2={sx(1)} y2={sy(baseline)} stroke="currentColor" strokeDasharray="4 3" />
        <text x={sx(1) - 6} y={sy(baseline) - 4} textAnchor="end" fontSize="10">random</text>
        <path className="pr-line" d={path} fill="none" stroke="currentColor" strokeWidth="2" />
        {op.recall !== null && op.precision !== null && (
          <circle className="operating-point" cx={sx(op.recall)} cy={sy(op.precision)} r="5">
            <title>{`threshold ${formatScore(op.threshold)}, P ${formatRatio(op.precision)}, R ${formatRatio(op.recall)}`}</title>
          </circle>
        )}
      </svg>
      <figcaption className="muted">
        {ap} · P/N = {positives}/{negatives}
      </figcaption>
    </figure>
  );
}
