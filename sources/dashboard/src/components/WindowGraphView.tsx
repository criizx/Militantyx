import { useId } from "react";
import type { KeyboardEvent } from "react";
import type { GraphNode, WindowGraph } from "../types";

interface Point {
  x: number;
  y: number;
}

const VIEW_SIZE = 520;
const NODE_RADIUS = 7;

function byId(a: GraphNode, b: GraphNode): number {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Deterministic two-ring layout: targets on the inner circle, context hosts on
 * the outer circle, each sorted by id. A single node is centered.
 */
export function layoutGraph(graph: WindowGraph, size: number): Map<number, Point> {
  const result = new Map<number, Point>();
  const nodes = graph.nodes;
  if (nodes.length === 0) return result;
  const c = size / 2;
  if (nodes.length === 1) {
    const only = nodes[0];
    if (only) result.set(only.index, { x: c, y: c });
    return result;
  }
  const targets = nodes.filter((n) => n.is_target).sort(byId);
  const context = nodes.filter((n) => !n.is_target).sort(byId);
  const outerR = size * 0.42;
  // With no context hosts the targets use the larger ring; otherwise inner ring.
  const innerR = context.length === 0 ? outerR : outerR * 0.5;
  const place = (list: GraphNode[], r: number, phase: number) => {
    list.forEach((n, i) => {
      if (list.length === 1 && r === innerR && context.length > 0) {
        result.set(n.index, { x: c, y: c });
        return;
      }
      const a = phase + (2 * Math.PI * i) / list.length;
      result.set(n.index, { x: c + r * Math.cos(a), y: c + r * Math.sin(a) });
    });
  };
  place(targets, innerR, -Math.PI / 2);
  place(context, outerR, -Math.PI / 2);
  return result;
}

export function WindowGraphView(props: {
  graph: WindowGraph;
  selectedNodeId?: string | null;
  highlightNodeIds?: string[];
  onSelectNode?: (node: GraphNode) => void;
}) {
  const { graph, selectedNodeId, highlightNodeIds, onSelectNode } = props;
  const markerId = `arrow-${useId()}`;

  if (graph.nodes.length === 0) {
    return <p className="muted">Empty window</p>;
  }

  const positions = layoutGraph(graph, VIEW_SIZE);
  const selected = graph.nodes.find((n) => n.id === selectedNodeId);
  const highlights = new Set(highlightNodeIds ?? []);

  const edges = graph.edges.flatMap((e, i) => {
    if (e.src === e.dst) return [];
    const a = positions.get(e.src);
    const b = positions.get(e.dst);
    if (!a || !b) return [];
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const len = Math.hypot(dx, dy);
    if (len === 0) return [];
    // Stop the line at the node boundary so the arrowhead stays visible.
    const trim = NODE_RADIUS + 2;
    const x2 = b.x - (dx / len) * trim;
    const y2 = b.y - (dy / len) * trim;
    const active = selected !== undefined && (e.src === selected.index || e.dst === selected.index);
    return [
      <line
        key={`${e.src}-${e.dst}-${i}`}
        className={active ? "edge edge-active" : "edge"}
        x1={a.x}
        y1={a.y}
        x2={x2}
        y2={y2}
        markerEnd={`url(#${markerId})`}
      />,
    ];
  });

  const activate = (node: GraphNode) => onSelectNode?.(node);

  return (
    <div className="window-graph">
      <svg
        viewBox={`0 0 ${VIEW_SIZE} ${VIEW_SIZE}`}
        width="100%"
        role="img"
        aria-label={`Host graph, window ${graph.window_id}`}
      >
        <defs>
          <marker
            id={markerId}
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" className="edge-arrow" />
          </marker>
        </defs>
        <g className="edges">{edges}</g>
        <g className="nodes">
          {graph.nodes.map((node) => {
            const p = positions.get(node.index);
            if (!p) return null;
            const isSelected = node.id === selectedNodeId;
            const classes = ["node", node.is_target ? "node-target" : "node-context"];
            if (isSelected) classes.push("node-selected");
            if (highlights.has(node.id)) classes.push("node-highlight");
            const onKeyDown = (ev: KeyboardEvent<SVGGElement>) => {
              if (ev.key === "Enter" || ev.key === " ") {
                ev.preventDefault();
                activate(node);
              }
            };
            return (
              <g
                key={node.index}
                className={classes.join(" ")}
                role="button"
                tabIndex={0}
                aria-label={node.id}
                onClick={() => activate(node)}
                onKeyDown={onKeyDown}
              >
                <title>{node.id}</title>
                <circle cx={p.x} cy={p.y} r={NODE_RADIUS} />
                {(node.is_target || isSelected) && (
                  <text className="node-label" x={p.x} y={p.y - NODE_RADIUS - 4} textAnchor="middle">
                    {node.id}
                  </text>
                )}
              </g>
            );
          })}
        </g>
      </svg>
      <div className="graph-legend">
        <span className="legend-item legend-target">workstation (target)</span>
        <span className="legend-item legend-context">context host</span>
        <span className="legend-counts">
          {graph.nodes.length} nodes · {graph.edges.length} edges
        </span>
      </div>
    </div>
  );
}
