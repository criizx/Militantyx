import { api, useApi } from "../api";
import { Loaded } from "../components/common";
import { formatRatio } from "../format";
import { href } from "../router";
import { type Comparison, type ComparisonMetric, hasComparison, type PairDeltaCi, type Stat3 } from "../types";

const METRICS: { key: string; label: string; title?: string }[] = [
  { key: "average_precision", label: "AP" },
  { key: "recall", label: "recall" },
  { key: "precision", label: "precision" },
  { key: "f1", label: "F1" },
  { key: "false_alerts_per_benign_node_hour", label: "FA / host·h", title: "False alerts per benign host-hour" },
];

const UNDEFINED = "Undefined for all seeds (see notes)";

function MeanStd({ stat }: { stat: Stat3 | undefined }) {
  if (!stat || stat.mean === null) return <span className="muted" title={UNDEFINED}>—</span>;
  return <>{`${formatRatio(stat.mean)} ± ${formatRatio(stat.std)}`}</>;
}

function MetricCell({ entry }: { entry: ComparisonMetric | undefined }) {
  const hasCi = entry && entry.ci_low !== null && entry.ci_high !== null;
  return (
    <td className="num">
      <MeanStd stat={entry} />
      {hasCi && (
        <span className="ci" title="Bootstrap CI over independent sessions (first seed's run)">
          [{formatRatio(entry.ci_low)}, {formatRatio(entry.ci_high)}]
        </span>
      )}
    </td>
  );
}

function compactParams(params: Record<string, unknown>): string {
  const text = Object.entries(params)
    .map(([k, v]) => `${k}=${String(v)}`)
    .join(" ");
  return text || "—";
}

function signed(v: number | null | undefined): { text: string; cls: string } {
  if (v === null || v === undefined || !Number.isFinite(v)) return { text: "—", cls: "muted" };
  if (v === 0) return { text: formatRatio(0), cls: "" };
  return v > 0
    ? { text: `+${formatRatio(v)}`, cls: "delta-pos" }
    : { text: `−${formatRatio(-v)}`, cls: "delta-neg" };
}

function DeltaCell({ value, ci }: { value: number | null | undefined; ci?: PairDeltaCi | null }) {
  const { text, cls } = signed(value);
  return (
    <td className={`num ${cls}`.trim()} title={value == null ? "Undefined" : undefined}>
      <span className={cls}>{text}</span>
      {ci && (
        <span className="ci" title="Paired bootstrap CI over independent sessions (first seed's runs)">
          [{signed(ci.ci_low).text}, {signed(ci.ci_high).text}]
        </span>
      )}
    </td>
  );
}

function View({ c }: { c: Comparison }) {
  const scenarios = [...new Set(c.rows.flatMap((r) => Object.keys(r.by_scenario)))].sort();
  const b = c.bootstrap;
  return (
    <>
      <p className="muted">
        experiment <b>{c.experiment.toUpperCase()}</b> · FPR {c.fpr} · seeds {c.seeds.join(", ")}
        {c.synthetic ? " · synthetic" : ""} ·{" "}
        {b.n_resamples
          ? `bootstrap ${b.n_resamples} resamples, ${b.ci === null ? "" : `${Math.round(b.ci * 100)}% CI, `}${b.n_groups} ${b.n_groups === 1 ? "group" : "groups"}`
          : "bootstrap off"}
      </p>
      {b.n_resamples > 0 && b.n_groups < 2 && (
        <p className="warning" role="note">
          CI not computed: a session-level bootstrap needs at least 2 independent test sessions.
        </p>
      )}
      {b.n_resamples > 0 && b.n_groups >= 2 && b.small_sample_warning && (
        <p className="warning" role="note">
          CI from {b.n_groups} independent sessions — treat as indicative.
        </p>
      )}
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>label</th>
              <th>params</th>
              {METRICS.map((m) => (
                <th key={m.key} className="num" title={m.title}>
                  {m.label}
                </th>
              ))}
              <th>runs</th>
            </tr>
          </thead>
          <tbody>
            {c.rows.map((row) => (
              <tr key={row.label}>
                <td>{row.label}</td>
                <td className="params">{compactParams(row.params)}</td>
                {METRICS.map((m) => (
                  <MetricCell key={m.key} entry={row.metrics[m.key]} />
                ))}
                <td className="run-links">
                  {row.runs.map((name) => (
                    <a key={name} href={href.run(name)}>
                      {name}
                    </a>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted">mean ± std over seeds; bootstrap CI beneath.</p>

      {c.pairs.length > 0 && (
        <>
          <h2>Questions</h2>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>question</th>
                  <th>a → b</th>
                  <th className="num" title="Target host-windows scored by both variants">
                    common targets
                  </th>
                  <th className="num">Δ recall</th>
                  <th className="num">Δ AP</th>
                </tr>
              </thead>
              <tbody>
                {c.pairs.map((p) => (
                  <tr key={`${p.a}-${p.b}`}>
                    <td>{p.question}</td>
                    <td>
                      {p.a} → {p.b}
                    </td>
                    <td className="num">{p.common_targets ?? "—"}</td>
                    <DeltaCell value={p.delta.recall} ci={p.delta_ci?.recall} />
                    <DeltaCell value={p.delta.average_precision} ci={p.delta_ci?.average_precision} />
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {scenarios.length > 0 && (
        <>
          <h2>Recall by scenario</h2>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>scenario</th>
                  {c.rows.map((r) => (
                    <th key={r.label} className="num">
                      {r.label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {scenarios.map((s) => (
                  <tr key={s}>
                    <td>{s}</td>
                    {c.rows.map((r) => {
                      const sc = r.by_scenario[s];
                      return (
                        <td key={r.label} className="num">
                          {sc && sc.known_malicious > 0 ? (
                            <MeanStd stat={sc.recall} />
                          ) : (
                            <span className="muted" title="No known malicious windows">
                              —
                            </span>
                          )}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {c.notes.length > 0 && (
        <>
          <h2>Notes</h2>
          <ul>
            {c.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

export function ComparisonPage() {
  const comparison = useApi((s) => api.comparison(s), "comparison");
  return (
    <section>
      <h1>Comparison</h1>
      <Loaded value={comparison}>
        {(data) =>
          hasComparison(data) ? (
            <View c={data} />
          ) : (
            <p className="muted">No comparison.json under --results.</p>
          )
        }
      </Loaded>
    </section>
  );
}
