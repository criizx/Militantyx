import { api, useApi } from "../api";
import { formatCount, Loaded } from "../components/common";
import { formatRatio, formatScore } from "../format";
import { href } from "../router";
import type { RunSummary } from "../types";

function Metric({ run, name }: { run: RunSummary; name: keyof RunSummary }) {
  const value = run[name] as number | null;
  const reason = run.undefined_metric_reasons[name as string];
  return (
    <td className="num" title={reason}>
      {value === null && reason ? <span className="muted">n/a</span> : formatRatio(value)}
    </td>
  );
}

export function RunsPage() {
  const runs = useApi((s) => api.runs(s), "runs");
  return (
    <section>
      <h1>Runs</h1>
      <p className="muted">
        One row per results directory with <code>metrics.json</code>. All runs share the
        calibration-derived threshold rule (FPR fixed on normal calibration); compare runs only on the
        same test split.
      </p>
      <Loaded value={runs}>
        {({ runs: rows }) =>
          rows.length === 0 ? (
            <p className="muted">No runs found under --results.</p>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>run</th>
                    <th>method</th>
                    <th className="num">threshold</th>
                    <th className="num">AP</th>
                    <th className="num">precision</th>
                    <th className="num">recall</th>
                    <th className="num">F1</th>
                    <th className="num" title="False alerts per benign host-hour">
                      FA / host·h
                    </th>
                    <th className="num">TP / FP / FN / TN</th>
                    <th className="num" title="Target observations with label −1 (excluded)">
                      unknown
                    </th>
                    <th className="num" title="Target observations not scored">
                      n/a
                    </th>
                    <th>scenarios</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((run) => run.error !== undefined ? (
                    <tr key={run.name}>
                      <td>{run.name}</td>
                      <td className="error" colSpan={11}>
                        {run.error}
                      </td>
                    </tr>
                  ) : (
                    <tr key={run.name}>
                      <td>
                        <a href={href.run(run.name)}>{run.name}</a>
                      </td>
                      <td>
                        {[run.method, run.variant].filter(Boolean).join(" · ") || "—"}
                      </td>
                      <td className="num">{formatScore(run.threshold)}</td>
                      <Metric run={run} name="average_precision" />
                      <Metric run={run} name="precision" />
                      <Metric run={run} name="recall" />
                      <Metric run={run} name="f1" />
                      <Metric run={run} name="false_alerts_per_benign_node_hour" />
                      <td className="num mono">
                        {[run.tp, run.fp, run.fn, run.tn].map(formatCount).join(" / ")}
                      </td>
                      <td className="num">{formatCount(run.unknown_target_labels)}</td>
                      <td className="num">{formatCount(run.not_applicable_target_observations)}</td>
                      <td>{run.scenarios.join(", ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </Loaded>
    </section>
  );
}
