import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { GraphNode, WindowGraph } from "../types";
import { WindowGraphView, layoutGraph } from "./WindowGraphView";

function node(index: number, id: string, is_target: boolean): GraphNode {
  return { id, index, is_target, features: {}, evidence_refs: [] };
}

function makeGraph(overrides: Partial<WindowGraph> = {}): WindowGraph {
  return {
    capture_id: "cap",
    window_id: "w1",
    window_start_ms: 0,
    window_end_ms: 60000,
    feature_names: [],
    nodes: [
      node(0, "10.0.0.2", true),
      node(1, "10.0.0.1", true),
      node(2, "8.8.8.8", false),
      node(3, "1.1.1.1", false),
      node(4, "9.9.9.9", false),
    ],
    edges: [
      { src: 0, dst: 2 },
      { src: 1, dst: 3 },
      { src: 2, dst: 4 },
      { src: 0, dst: 0 },
    ],
    ...overrides,
  };
}

afterEach(cleanup);

describe("layoutGraph", () => {
  it("is deterministic and inside bounds", () => {
    const g = makeGraph();
    const a = layoutGraph(g, 520);
    const b = layoutGraph(makeGraph(), 520);
    expect([...a.entries()]).toEqual([...b.entries()]);
    expect(a.size).toBe(g.nodes.length);
    for (const p of a.values()) {
      expect(p.x).toBeGreaterThanOrEqual(0);
      expect(p.x).toBeLessThanOrEqual(520);
      expect(p.y).toBeGreaterThanOrEqual(0);
      expect(p.y).toBeLessThanOrEqual(520);
    }
  });

  it("places targets closer to the center than context nodes", () => {
    const g = makeGraph();
    const pos = layoutGraph(g, 520);
    const dist = (i: number) => {
      const p = pos.get(i);
      if (!p) throw new Error("missing");
      return Math.hypot(p.x - 260, p.y - 260);
    };
    const maxTarget = Math.max(...g.nodes.filter((n) => n.is_target).map((n) => dist(n.index)));
    const minContext = Math.min(...g.nodes.filter((n) => !n.is_target).map((n) => dist(n.index)));
    expect(maxTarget).toBeLessThan(minContext);
  });

  it("centers a single node", () => {
    const g = makeGraph({ nodes: [node(0, "10.0.0.1", true)], edges: [] });
    expect(layoutGraph(g, 520).get(0)).toEqual({ x: 260, y: 260 });
  });
});

describe("WindowGraphView", () => {
  it("calls onSelectNode on click and Enter", () => {
    const g = makeGraph();
    const onSelect = vi.fn();
    render(<WindowGraphView graph={g} onSelectNode={onSelect} />);
    const btn = screen.getByRole("button", { name: "8.8.8.8" });
    fireEvent.click(btn);
    expect(onSelect).toHaveBeenLastCalledWith(g.nodes[2]);
    fireEvent.keyDown(screen.getByRole("button", { name: "10.0.0.1" }), { key: "Enter" });
    expect(onSelect).toHaveBeenLastCalledWith(g.nodes[1]);
    expect(onSelect).toHaveBeenCalledTimes(2);
  });

  it("marks edges of the selected node active and skips self-loops", () => {
    const { container } = render(<WindowGraphView graph={makeGraph()} selectedNodeId="8.8.8.8" />);
    const lines = container.querySelectorAll("line.edge");
    expect(lines).toHaveLength(3);
    expect(container.querySelectorAll("line.edge-active")).toHaveLength(2);
    expect(container.querySelectorAll("g.node-selected")).toHaveLength(1);
    expect(screen.getByRole("img", { name: "Host graph, window w1" })).toBeTruthy();
    expect(screen.getByText("5 nodes · 4 edges")).toBeTruthy();
  });

  it("applies highlight class", () => {
    const { container } = render(<WindowGraphView graph={makeGraph()} highlightNodeIds={["1.1.1.1"]} />);
    expect(container.querySelectorAll("g.node-highlight")).toHaveLength(1);
  });

  it("renders empty state", () => {
    render(<WindowGraphView graph={makeGraph({ nodes: [], edges: [] })} />);
    expect(screen.getByText("Empty window")).toBeTruthy();
  });
});
