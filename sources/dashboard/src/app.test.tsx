import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { formatTime } from "./components/common";
import { href, parseRoute } from "./router";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

describe("formatTime", () => {
  it("formats UTC and tolerates invalid input", () => {
    expect(formatTime(60000)).toBe("1970-01-01 00:01:00Z");
    expect(formatTime(undefined)).toBe("—");
    expect(formatTime(Number.NaN)).toBe("—");
  });
});

describe("parseRoute", () => {
  it("parses every page and round-trips href", () => {
    expect(parseRoute("")).toEqual({ page: "runs" });
    expect(parseRoute(href.run("n1 test"))).toEqual({ page: "run", name: "n1 test" });
    expect(parseRoute(href.comparison())).toEqual({ page: "comparison" });
    expect(parseRoute(href.captures())).toEqual({ page: "captures" });
    expect(parseRoute(href.capture("cap/1"))).toEqual({ page: "capture", captureId: "cap/1" });
    expect(parseRoute(href.window("cap", "7", "10.0.0.5"))).toEqual({
      page: "window",
      captureId: "cap",
      windowId: "7",
      nodeId: "10.0.0.5",
    });
    expect(parseRoute("#/nope").page).toBe("not-found");
    expect(parseRoute("#/runs/%E0%A4%A").page).toBe("not-found");
  });
});

const observation = {
  capture_id: "cap",
  scenario: "c2",
  window_id: "3",
  node_id: "10.0.0.5",
  window_start_ms: 180000,
  window_end_ms: 240000,
  label: -1,
  status: "scored",
  score: 2.5,
  threshold: 1,
  target: true,
  alert: true,
  evidence_refs: ["f1"],
  top_residual_features: ["log1p_packets_out"],
  top_residual_values: [4.2],
};

const metrics = {
  threshold: 1,
  tp: 1,
  fp: 0,
  fn: 0,
  tn: 3,
  precision: 1,
  recall: 1,
  f1: 1,
  average_precision: null,
  false_alerts_per_benign_node_hour: 0,
  unknown_target_labels: 1,
  not_applicable_target_observations: 0,
  undefined_metric_reasons: { average_precision: "requires both normal and malicious targets" },
  by_scenario: {},
};

const responses: Record<string, unknown> = {
  "/api/health": { status: "ok", synthetic: true, title: null, note: null },
  "/api/runs/n1": { name: "n1", metrics },
  "/api/runs/n1/pr": {
    name: "n1",
    average_precision: null,
    positives: 1,
    negatives: 0,
    operating_point: { threshold: 1, precision: 1, recall: 1 },
    points: [],
    reason: "PR curve requires both normal and malicious targets",
  },
  "/api/runs/n1/histogram": { name: "n1", edges: [], counts: {}, threshold: 1 },
  "/api/runs/n1/observations": { name: "n1", total: 1, offset: 0, limit: 50, items: [observation] },
  "/api/captures/cap/flows": {
    capture_id: "cap",
    flows: [
      {
        capture_id: "cap",
        flow_id: "f1",
        protocol: 6,
        scope: "",
        a: { ip: "10.0.0.5", port: 50000 },
        b: { ip: "203.0.113.9", port: 443 },
        initiator: "a",
        start_ns: "0",
        last_ns: "1",
        a_to_b: { packets: 3, bytes: 180, flags: 2 },
        b_to_a: { packets: 2, bytes: 120, flags: 18 },
        end_reason: "idle",
        truncated: false,
      },
    ],
    missing: [],
  },
};

function stubApi() {
  const fetchMock = vi.fn(async (input: string) => {
    const path = input.split("?")[0]!;
    const body = responses[path];
    return new Response(JSON.stringify(body ?? { error: "not found" }), { status: body ? 200 : 404 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

describe("App", () => {
  it("shows the synthetic banner, keeps unknown labels distinct and loads evidence flows", async () => {
    stubApi();
    window.location.hash = href.run("n1");
    render(<App />);
    expect(await screen.findByText(/Synthetic data/)).toBeTruthy();
    expect(await screen.findByText("PR curve requires both normal and malicious targets")).toBeTruthy();
    const row = (await screen.findAllByText("10.0.0.5"))[0]!.closest("tr")!;
    expect(row.textContent).toContain("unknown");
    expect(row.textContent).not.toContain("normal");
    fireEvent.click(row);
    expect(await screen.findByText("203.0.113.9:443")).toBeTruthy();
    expect(screen.getByText("Open window graph →").getAttribute("href")).toBe(
      href.window("cap", "3", "10.0.0.5"),
    );
  });

  it("renders the comparison page with signed deltas and undefined as a dash", async () => {
    const stat = { mean: 0.5, std: 0.1, values: [0.5], ci_low: 0.3, ci_high: 0.7, ci_seed: 42 };
    const row = (label: string, ap: number | null) => ({
      label,
      variant: label,
      params: {},
      runs: [`${label}-s42`],
      metrics: {
        average_precision: ap === null ? { ...stat, mean: null, std: null, ci_low: null, ci_high: null } : stat,
        recall: stat,
      },
      by_scenario: {
        c2: { recall: { mean: 1, std: 0, values: [1] }, known_malicious: 3, known_normal: 5 },
      },
    });
    responses["/api/comparison"] = {
      schema: "militantyx-comparison-v1",
      experiment: "e1",
      synthetic: true,
      fpr: 0.05,
      seeds: [42],
      rows: [row("B0", null), row("B1", 0.5)],
      pairs: [
        {
          a: "B0",
          b: "B1",
          question: "Does it help?",
          delta: { recall: -0.25, average_precision: 0.1 },
          delta_ci: { recall: { ci_low: -0.5, ci_high: 0.125, valid_resamples: 50 }, average_precision: null },
          cohort: "common",
          common_targets: 37,
        },
      ],
      bootstrap: { n_resamples: 50, ci: 0.95, n_groups: 2, small_sample_warning: true },
      notes: ["a note"],
    };
    stubApi();
    window.location.hash = href.comparison();
    render(<App />);
    expect(await screen.findByText(/CI from 2 independent sessions/)).toBeTruthy();
    expect(screen.getByText("−0.250").className).toContain("delta-neg");
    expect(screen.getByText("+0.100").className).toContain("delta-pos");
    expect(screen.getByText("37")).toBeTruthy();
    expect(screen.getByText(/\[−0\.500, \+0\.125\]/)).toBeTruthy();
    expect(screen.getByText("B1-s42").getAttribute("href")).toBe(href.run("B1-s42"));
    expect(screen.getByText("a note")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Comparison" })).toBeTruthy();
    delete responses["/api/comparison"];
  });

  it("flags a degraded window", async () => {
    responses["/api/captures/cap/windows/3"] = {
      capture_id: "cap",
      window_id: "3",
      window_start_ms: 0,
      window_end_ms: 60000,
      status: "degraded",
      rejected_packets: 2,
      feature_names: ["f"],
      nodes: [{ id: "10.0.0.5", index: 0, is_target: true, features: { f: 1 }, evidence_refs: [] }],
      edges: [],
    };
    stubApi();
    window.location.hash = href.window("cap", "3", "10.0.0.5");
    render(<App />);
    expect(await screen.findByText(/Degraded window: 2 malformed packet/)).toBeTruthy();
    delete responses["/api/captures/cap/windows/3"];
  });

  it("lists broken runs and captures with their error", async () => {
    responses["/api/runs"] = { runs: [{ name: "half-written", error: "Failed to read metrics.json: EOF" }] };
    responses["/api/captures"] = {
      captures: [{ capture_id: null, directory: "bad", has_quality: false, error: "Failed to read quality.json: EOF" }],
    };
    stubApi();
    const view = render(<App />);
    expect(await screen.findByText("half-written")).toBeTruthy();
    expect(screen.getByText("Failed to read metrics.json: EOF")).toBeTruthy();
    view.unmount();
    window.location.hash = href.captures();
    render(<App />);
    expect(await screen.findByText("Failed to read quality.json: EOF")).toBeTruthy();
    delete responses["/api/runs"];
    delete responses["/api/captures"];
  });

  it("reports an unavailable API", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("{\"error\":\"down\"}", { status: 503 })));
    render(<App />);
    expect(await screen.findByText(/API unavailable: down/)).toBeTruthy();
  });
});
