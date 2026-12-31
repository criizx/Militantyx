import { api, useApi } from "../api";
import type { FlowLookup } from "../types";
import { formatCount, Loaded } from "./common";

const PROTOCOLS: Record<number, string> = { 6: "TCP", 17: "UDP" };
const MAX_IDS = 500;

/** Resolves `evidence_refs` (flow ids) against the capture's `flows.ndjson`. */
export function FlowTable({ captureId, flowIds }: { captureId: string; flowIds: string[] }) {
  const ids = flowIds.slice(0, MAX_IDS);
  const flows = useApi(
    (signal) =>
      ids.length
        ? api.flows(captureId, ids, signal)
        : Promise.resolve<FlowLookup>({ capture_id: captureId, flows: [], missing: [] }),
    `${captureId}|${ids.join(",")}`,
  );
  if (flowIds.length === 0) return <p className="muted">No evidence flows in this window.</p>;
  return (
    <Loaded value={flows}>
      {({ flows: rows, missing }) => (
        <>
          {flowIds.length > MAX_IDS && (
            <p className="muted">
              Showing first {MAX_IDS} of {flowIds.length} flows.
            </p>
          )}
          {missing.length > 0 && (
            <p className="warning">
              {missing.length} flow id(s) not found in flows.ndjson: {missing.slice(0, 5).join(", ")}
              {missing.length > 5 ? "…" : ""}
            </p>
          )}
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>flow_id</th>
                  <th>proto</th>
                  <th>A</th>
                  <th>B</th>
                  <th>initiator</th>
                  <th className="num">A→B pkts / bytes</th>
                  <th className="num">B→A pkts / bytes</th>
                  <th>end</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((f) => (
                  <tr key={f.flow_id}>
                    <td className="mono">{f.flow_id}</td>
                    <td>{PROTOCOLS[f.protocol] ?? f.protocol}</td>
                    <td className="mono">
                      {f.a.ip}:{f.a.port}
                    </td>
                    <td className="mono">
                      {f.b.ip}:{f.b.port}
                    </td>
                    <td>{f.initiator}</td>
                    <td className="num">
                      {formatCount(f.a_to_b.packets)} / {formatCount(f.a_to_b.bytes)}
                    </td>
                    <td className="num">
                      {formatCount(f.b_to_a.packets)} / {formatCount(f.b_to_a.bytes)}
                    </td>
                    <td>
                      {f.end_reason}
                      {f.truncated ? " (truncated)" : ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Loaded>
  );
}
