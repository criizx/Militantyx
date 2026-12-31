import { useState } from "react";
import { api, useApi } from "../api";
import { AlertBadge, formatCount, formatTime, LabelBadge, Loaded, Stat } from "../components/common";
import { FlowTable } from "../components/FlowTable";
import { PrCurveChart } from "../components/PrCurveChart";
import { ScoreHistogram } from "../components/ScoreHistogram";
import { formatRatio, formatScore } from "../format";
import { href } from "../router";
import type { Label, Observation, ObservationQuery, RunMetrics, ScenarioMetrics } from "../types";

const PAGE_SIZE = 50;

function MetricsSummary({ metrics }: { metrics: RunMetrics }) {
  const reasons = metrics.undefined_metric_reasons ?? {};
  const ratio = (key: keyof ScenarioMetrics) => {
    const value = metrics[key] as number | null;
    return value === null && reasons[key] ? <span title={reasons[key]}>n/a</span> : formatRatio(value);
  };
  return (
    <>
      <div className="stats">
        <Stat label="threshold" value={formatScore(metrics.threshold)} hint="Quantile of normal calibration scores" />
        <Stat label="AP" value={ratio("average_precision")} />
        <Stat label="precision" value={ratio("precision")} />
        <Stat label="recall" value={ratio("recall")} />
        <Stat label="F1" value={ratio("f1")} />
        <Stat label="FA / host·h" value={ratio("false_alerts_per_benign_node_hour")} />
        <Stat
          label="TP / FP / FN / TN"
          value={[metrics.tp, metrics.fp, metrics.fn, metrics.tn].map(formatCount).join(" / ")}
        />
        <Stat
          label="unknown labels"
          value={formatCount(metrics.unknown_target_labels)}
          hint="Targets with label −1 are excluded from metrics, not counted as normal"
        />
        <Stat
          label="degraded"
          value={formatCount(metrics.degraded_target_observations)}
          hint="Targets in windows with rejected malformed packets; excluded from metrics"
        />
        <Stat label="not scored" value={formatCount(metrics.not_applicable_target_observations)} />
      </div>
      {Object.keys(reasons).length > 0 && (
        <ul className="muted small">
          {Object.entries(reasons).map(([key, reason]) => (
            <li key={key}>
              {key} undefined: {reason}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function ScenarioTable({ byScenario }: { byScenario: Record<string, ScenarioMetrics> }) {
  const entries = Object.entries(byScenario);
  if (entries.length === 0) return null;
  return (
    <>
      <h2>By scenario</h2>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>scenario</th>
              <th className="num">targets</th>
              <th className="num">known</th>
              <th className="num">TP / FP / FN / TN</th>
              <th className="num">precision</th>
              <th className="num">recall</th>
              <th className="num">FA / host·h</th>
            </tr>
          </thead>
          <tbody>
            {entries.map(([name, m]) => (
              <tr key={name}>
                <td>{name}</td>
                <td className="num">{formatCount(m.target_observations)}</td>
                <td className="num">{formatCount(m.known_labels)}</td>
                <td className="num mono">{[m.tp, m.fp, m.fn, m.tn].map(formatCount).join(" / ")}</td>
                <td className="num" title={m.undefined_metric_reasons.precision}>
                  {formatRatio(m.precision)}
                </td>
                <td className="num" title={m.undefined_metric_reasons.recall}>
                  {formatRatio(m.recall)}
                </td>
                <td className="num" title={m.undefined_metric_reasons.false_alerts_per_benign_node_hour}>
                  {formatRatio(m.false_alerts_per_benign_node_hour)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function ObservationDetail({ obs, onClose }: { obs: Observation; onClose: () => void }) {
  const features = obs.top_residual_features ?? [];
  const values = obs.top_residual_values ?? [];
  return (
    <aside className="panel" aria-label="Observation detail">
      <header className="panel-header">
        <h3 className="mono">
          {obs.node_id} · window {obs.window_id}
        </h3>
        <button type="button" onClick={onClose}>
          Close
        </button>
      </header>
      <p>
        {obs.capture_id} · {formatTime(obs.window_start_ms)} → {formatTime(obs.window_end_ms)} ·{" "}
        <LabelBadge label={obs.label} /> <AlertBadge alert={obs.alert} />
      </p>
      <p>
        score <strong>{formatScore(obs.score)}</strong> vs threshold {formatScore(obs.threshold)}
        {obs.status && obs.status !== "scored" ? ` · status ${obs.status}` : ""}
      </p>
      {features.length > 0 && (
        <>
          <h4>Top residual features</h4>
          <table>
            <tbody>
              {features.map((name, i) => (
                <tr key={name}>
                  <td className="mono">{name}</td>
                  <td className="num">{formatScore(values[i])}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      <p>
        <a href={href.window(obs.capture_id, obs.window_id, obs.node_id)}>Open window graph →</a>
      </p>
      <h4>Evidence flows ({obs.evidence_refs.length})</h4>
      <FlowTable captureId={obs.capture_id} flowIds={obs.evidence_refs} />
    </aside>
  );
}

function Observations({ name, scenarios }: { name: string; scenarios: string[] }) {
  const [query, setQuery] = useState<ObservationQuery>({ sort: "score_desc", targets: "only" });
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Observation | null>(null);
  const full = { ...query, limit: PAGE_SIZE, offset };
  const page = useApi((s) => api.observations(name, full, s), `${name}|${JSON.stringify(full)}`);
  const update = (patch: ObservationQuery) => {
    setQuery((q) => ({ ...q, ...patch }));
    setOffset(0);
  };
  return (
    <>
      <h2>Observations</h2>
      <form className="filters" onSubmit={(e) => e.preventDefault()}>
        <label>
          <input
            type="checkbox"
            checked={query.alerts_only ?? false}
            onChange={(e) => update({ alerts_only: e.target.checked || undefined })}
          />{" "}
          alerts only
        </label>
        <label>
          label{" "}
          <select
            value={query.label ?? ""}
            onChange={(e) =>
              update({ label: e.target.value === "" ? undefined : (Number(e.target.value) as Label) })
            }
          >
            <option value="">any</option>
            <option value="1">malicious</option>
            <option value="0">normal</option>
            <option value="-1">unknown</option>
          </select>
        </label>
        <label>
          scenario{" "}
          <select value={query.scenario ?? ""} onChange={(e) => update({ scenario: e.target.value || undefined })}>
            <option value="">any</option>
            {scenarios.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label>
          nodes{" "}
          <select
            value={query.targets ?? "only"}
            onChange={(e) => update({ targets: e.target.value as "only" | "all" })}
          >
            <option value="only">targets</option>
            <option value="all">all</option>
          </select>
        </label>
        <label>
          sort{" "}
          <select
            value={query.sort ?? "score_desc"}
            onChange={(e) => update({ sort: e.target.value as ObservationQuery["sort"] })}
          >
            <option value="score_desc">score ↓</option>
            <option value="score_asc">score ↑</option>
            <option value="time">time</option>
          </select>
        </label>
        <label>
          host{" "}
          <input
            type="search"
            placeholder="IP substring"
            value={query.q ?? ""}
            onChange={(e) => update({ q: e.target.value || undefined })}
          />
        </label>
      </form>
      <div className={selected ? "split" : undefined}>
        <Loaded value={page}>
          {(p) => (
            <div>
              <div className="table-scroll">
                <table className="selectable">
                  <thead>
                    <tr>
                      <th>host</th>
                      <th>capture · window</th>
                      <th>start (UTC)</th>
                      <th>scenario</th>
                      <th>label</th>
                      <th className="num">score</th>
                      <th>alert</th>
                      <th>top residual</th>
                    </tr>
                  </thead>
                  <tbody>
                    {p.items.map((o) => {
                      const key = `${o.capture_id}|${o.window_id}|${o.node_id}`;
                      const isSelected =
                        selected !== null &&
                        key === `${selected.capture_id}|${selected.window_id}|${selected.node_id}`;
                      return (
                        <tr
                          key={key}
                          className={isSelected ? "selected" : undefined}
                          tabIndex={0}
                          onClick={() => setSelected(o)}
                          onKeyDown={(e) => e.key === "Enter" && setSelected(o)}
                        >
                          <td className="mono">{o.node_id}</td>
                          <td className="mono">
                            {o.capture_id} · {o.window_id}
                          </td>
                          <td className="mono">{formatTime(o.window_start_ms)}</td>
                          <td>{o.scenario ?? "—"}</td>
                          <td>
                            <LabelBadge label={o.label} />
                          </td>
                          <td className="num">{formatScore(o.score)}</td>
                          <td>
                            <AlertBadge alert={o.alert} />
                          </td>
                          <td className="mono small">{(o.top_residual_features ?? []).join(", ")}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="pager">
                <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
                  ← Prev
                </button>
                <span>
                  {p.total === 0 ? 0 : offset + 1}–{Math.min(offset + PAGE_SIZE, p.total)} of{" "}
                  {formatCount(p.total)}
                </span>
                <button
                  type="button"
                  disabled={offset + PAGE_SIZE >= p.total}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                >
                  Next →
                </button>
              </div>
            </div>
          )}
        </Loaded>
        {selected && <ObservationDetail obs={selected} onClose={() => setSelected(null)} />}
      </div>
    </>
  );
}

export function RunPage({ name }: { name: string }) {
  const [bins, setBins] = useState(30);
  const run = useApi((s) => api.run(name, s), name);
  const pr = useApi((s) => api.pr(name, s), name);
  const histogram = useApi((s) => api.histogram(name, bins, s), `${name}|${bins}`);
  return (
    <section>
      <p>
        <a href={href.runs()}>← Runs</a>
      </p>
      <h1>{name}</h1>
      <Loaded value={run}>
        {({ metrics }) => (
          <>
            <MetricsSummary metrics={metrics} />
            <div className="grid-2">
              <figure>
                <figcaption>Precision–recall (targets with known labels)</figcaption>
                <Loaded value={pr}>{(curve) => <PrCurveChart curve={curve} />}</Loaded>
              </figure>
              <figure>
                <figcaption>
                  Score distribution{" "}
                  <select aria-label="bins" value={bins} onChange={(e) => setBins(Number(e.target.value))}>
                    {[10, 30, 60, 100].map((b) => (
                      <option key={b} value={b}>
                        {b} bins
                      </option>
                    ))}
                  </select>
                </figcaption>
                <Loaded value={histogram}>{(h) => <ScoreHistogram histogram={h} />}</Loaded>
              </figure>
            </div>
            <ScenarioTable byScenario={metrics.by_scenario ?? {}} />
            <Observations name={name} scenarios={Object.keys(metrics.by_scenario ?? {})} />
          </>
        )}
      </Loaded>
    </section>
  );
}
