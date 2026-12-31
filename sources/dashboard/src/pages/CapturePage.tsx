import { api, useApi } from "../api";
import { formatCount, formatTime, Loaded } from "../components/common";
import { href } from "../router";

function QualityTable({ quality }: { quality: Record<string, unknown> }) {
  const issues = (quality.issues ?? {}) as Record<string, number>;
  const scalars = Object.entries(quality).filter(([k, v]) => k !== "issues" && typeof v !== "object");
  return (
    <div className="grid-2">
      <table>
        <tbody>
          {scalars.map(([key, value]) => (
            <tr key={key}>
              <th>{key}</th>
              <td className={key === "monotonic_ok" && value === false ? "mono warning" : "mono"}>
                {String(value)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <table>
        <thead>
          <tr>
            <th>decode issue</th>
            <th className="num">count</th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(issues).map(([key, count]) => (
            <tr key={key}>
              <td>{key}</td>
              <td className={count ? "num warning" : "num"}>{formatCount(count)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function CapturePage({ captureId }: { captureId: string }) {
  const capture = useApi((s) => api.capture(captureId, s), captureId);
  return (
    <section>
      <p>
        <a href={href.captures()}>← Captures</a>
      </p>
      <h1>{captureId}</h1>
      <Loaded value={capture}>
        {(c) => (
          <>
            <h2>Quality</h2>
            {c.quality ? (
              <>
                {c.quality.monotonic_ok === false && (
                  <p className="warning">
                    Timestamps are not monotonic: preprocess with <code>reordercap</code>.
                  </p>
                )}
                <QualityTable quality={c.quality} />
              </>
            ) : (
              <p className="warning">quality.json is missing for this capture.</p>
            )}
            <h2>Windows ({c.windows.length})</h2>
            <p className="muted">
              Window size {c.window_ms ? `${c.window_ms / 1000} s` : "unknown"} · {c.feature_names.length}{" "}
              features per node
            </p>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>window</th>
                    <th>start (UTC)</th>
                    <th>end (UTC)</th>
                    <th className="num">nodes</th>
                    <th className="num">targets</th>
                    <th className="num">edges</th>
                  </tr>
                </thead>
                <tbody>
                  {c.windows.map((w) => (
                    <tr key={w.window_id}>
                      <td>
                        <a href={href.window(captureId, w.window_id)}>{w.window_id}</a>
                      </td>
                      <td className="mono">{formatTime(w.window_start_ms)}</td>
                      <td className="mono">{formatTime(w.window_end_ms)}</td>
                      <td className="num">{formatCount(w.nodes)}</td>
                      <td className="num">{formatCount(w.targets)}</td>
                      <td className="num">{formatCount(w.edges)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Loaded>
    </section>
  );
}
