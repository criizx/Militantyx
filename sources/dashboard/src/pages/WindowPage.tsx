import { api, useApi } from "../api";
import { formatTime, Loaded } from "../components/common";
import { FlowTable } from "../components/FlowTable";
import { WindowGraphView } from "../components/WindowGraphView";
import { formatScore } from "../format";
import { href } from "../router";

export function WindowPage({
  captureId,
  windowId,
  nodeId,
}: {
  captureId: string;
  windowId: string;
  nodeId: string | null;
}) {
  const graph = useApi((s) => api.window(captureId, windowId, s), `${captureId}|${windowId}`);
  return (
    <section>
      <p>
        <a href={href.capture(captureId)}>← {captureId}</a>
      </p>
      <h1>Window {windowId}</h1>
      <Loaded value={graph}>
        {(g) => {
          const node = g.nodes.find((n) => n.id === nodeId) ?? null;
          return (
            <>
              <p className="muted">
                {formatTime(g.window_start_ms)} → {formatTime(g.window_end_ms)} · click a host to see its
                features and flows
              </p>
              {g.status === "degraded" && (
                <p>
                  Degraded window: {g.rejected_packets} malformed packet(s) rejected; excluded from training and
                  calibration.
                </p>
              )}
              <div className="grid-2">
                <WindowGraphView
                  graph={g}
                  selectedNodeId={nodeId}
                  onSelectNode={(n) => {
                    window.location.hash = href.window(captureId, windowId, n.id);
                  }}
                />
                <div>
                  {node ? (
                    <>
                      <h2 className="mono">{node.id}</h2>
                      <p>{node.is_target ? "workstation (target)" : "context host — no decision is made"}</p>
                      <table>
                        <thead>
                          <tr>
                            <th>feature</th>
                            <th className="num">value</th>
                          </tr>
                        </thead>
                        <tbody>
                          {g.feature_names.map((name) => (
                            <tr key={name}>
                              <td className="mono">{name}</td>
                              <td className="num">{formatScore(node.features[name])}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </>
                  ) : (
                    <p className="muted">
                      {nodeId ? `Host ${nodeId} is not in this window.` : "No host selected."}
                    </p>
                  )}
                </div>
              </div>
              {node && (
                <>
                  <h2>Flows of {node.id} in this window ({node.evidence_refs.length})</h2>
                  <FlowTable captureId={captureId} flowIds={node.evidence_refs} />
                </>
              )}
            </>
          );
        }}
      </Loaded>
    </section>
  );
}
