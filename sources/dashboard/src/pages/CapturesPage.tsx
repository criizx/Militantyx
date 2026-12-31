import { api, useApi } from "../api";
import { formatCount, Loaded } from "../components/common";
import { href } from "../router";

export function CapturesPage() {
  const captures = useApi((s) => api.captures(s), "captures");
  return (
    <section>
      <h1>Captures</h1>
      <p className="muted">
        Output directories of <code>militantyx extract</code> (<code>graphs.json</code>,{" "}
        <code>flows.ndjson</code>, <code>quality.json</code>).
      </p>
      <Loaded value={captures}>
        {({ captures: rows }) =>
          rows.length === 0 ? (
            <p className="muted">No captures found under --extracts.</p>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>capture_id</th>
                    <th>directory</th>
                    <th className="num">records</th>
                    <th className="num">accepted</th>
                    <th className="num">rejected</th>
                    <th className="num">outside scope</th>
                    <th className="num">payload truncated</th>
                    <th className="num">flows</th>
                    <th className="num">windows</th>
                    <th className="num">skipped (no targets)</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((c) => c.error !== undefined ? (
                    <tr key={`broken/${c.directory}`}>
                      <td>—</td>
                      <td className="mono">{c.directory}</td>
                      <td className="error" colSpan={8}>
                        {c.error}
                      </td>
                    </tr>
                  ) : (
                    <tr key={c.capture_id}>
                      <td>
                        <a href={href.capture(c.capture_id)}>{c.capture_id}</a>
                        {!c.has_quality && <span className="badge warn">no quality.json</span>}
                      </td>
                      <td className="mono">{c.directory}</td>
                      <td className="num">{formatCount(c.records)}</td>
                      <td className="num">{formatCount(c.accepted)}</td>
                      <td className={c.rejected ? "num warning" : "num"}>{formatCount(c.rejected)}</td>
                      <td className="num">{formatCount(c.outside_scope)}</td>
                      <td className="num">{formatCount(c.payload_truncated)}</td>
                      <td className="num">{formatCount(c.flows_total)}</td>
                      <td className="num">{formatCount(c.windows_emitted)}</td>
                      <td className="num">{formatCount(c.windows_skipped_no_targets)}</td>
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
