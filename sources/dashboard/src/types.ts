// Response shapes of the read-only dashboard API (`sources/dashboard/server`).
// Keep in sync with the Go handlers; the server is the source of truth.

export type Label = -1 | 0 | 1;

export interface Meta {
  status: "ok";
  results_root: string | null;
  extracts_root: string | null;
  title: string | null;
  synthetic: boolean;
  note: string | null;
}

/** A run whose metrics.json could not be read; the other runs stay available. */
export interface BrokenRun {
  name: string;
  error: string;
}

export interface RunSummary {
  error?: undefined;
  name: string;
  variant: string | null;
  method: string | null;
  threshold: number | null;
  average_precision: number | null;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  false_alerts_per_benign_node_hour: number | null;
  tp: number | null;
  fp: number | null;
  fn: number | null;
  tn: number | null;
  target_observations: number | null;
  scored_target_observations: number | null;
  not_applicable_target_observations: number;
  unknown_target_labels: number | null;
  undefined_metric_reasons: Record<string, string>;
  scenarios: string[];
  has_scores: boolean;
}

export interface ScenarioMetrics {
  target_observations: number;
  scored_target_observations: number;
  not_applicable_target_observations: number;
  known_labels: number;
  unknown_target_labels: number;
  // Targets in degraded windows: scored, but outside the main metrics (absent in older runs).
  degraded_target_observations?: number;
  threshold: number | null;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  average_precision: number | null;
  false_alerts: number;
  benign_node_hours: number;
  false_alerts_per_benign_node_hour: number | null;
  undefined_metric_reasons: Record<string, string>;
}

export interface RunMetrics extends ScenarioMetrics {
  observations?: number;
  variant?: string;
  baseline?: { variant?: string; method?: string; [key: string]: unknown };
  by_scenario?: Record<string, ScenarioMetrics>;
  [key: string]: unknown;
}

export interface PrPoint {
  precision: number;
  recall: number;
  threshold: number | null;
}

export interface PrCurve {
  name: string;
  average_precision: number | null;
  positives: number;
  negatives: number;
  operating_point: {
    threshold: number | null;
    precision: number | null;
    recall: number | null;
  };
  points: PrPoint[];
  reason: string | null;
}

export interface Histogram {
  name: string;
  edges: number[];
  counts: { normal: number[]; malicious: number[]; unknown: number[] };
  threshold: number | null;
  // Scored targets left out because their window is degraded; absent when there are none.
  degraded_excluded?: number;
}

export interface Observation {
  capture_id: string;
  group_id?: string;
  scenario?: string;
  window_id: string;
  node_id: string;
  window_start_ms: number;
  window_end_ms: number;
  window_status?: "ok" | "degraded";
  label: Label;
  status?: "scored" | "not_applicable" | string;
  score: number | null;
  threshold?: number | null;
  target: boolean;
  alert: boolean;
  evidence_refs: string[];
  top_residual_features?: string[];
  top_residual_values?: number[];
}

export interface ObservationPage {
  name: string;
  total: number;
  offset: number;
  limit: number;
  items: Observation[];
}

export interface ObservationQuery {
  targets?: "only" | "all";
  alerts_only?: boolean;
  scenario?: string;
  status?: string;
  capture_id?: string;
  window_id?: string;
  label?: Label;
  q?: string;
  sort?: "score_desc" | "score_asc" | "time";
  limit?: number;
  offset?: number;
}

/** An extract directory whose capture id could not be read. */
export interface BrokenCapture {
  capture_id: null;
  directory: string;
  has_quality: false;
  error: string;
}

export interface CaptureSummary {
  error?: undefined;
  capture_id: string;
  directory: string;
  records: number | null;
  accepted: number | null;
  rejected: number | null;
  outside_scope: number | null;
  payload_truncated: number | null;
  flows_total: number | null;
  windows_emitted: number | null;
  windows_skipped_no_targets: number | null;
  has_quality: boolean;
}

export interface WindowSummary {
  window_id: string;
  window_start_ms: number;
  window_end_ms: number;
  nodes: number;
  edges: number;
  targets: number;
}

export interface CaptureDetail {
  capture_id: string;
  directory: string;
  window_ms: number | null;
  feature_names: string[];
  quality: Record<string, unknown> | null;
  windows: WindowSummary[];
}

export interface GraphNode {
  id: string;
  index: number;
  is_target: boolean;
  features: Record<string, number>;
  evidence_refs: string[];
}

export interface GraphEdge {
  src: number;
  dst: number;
  // Total IP bytes src -> dst in the window; absent in older extracts.
  ip_bytes?: number;
}

export interface WindowGraph {
  capture_id: string;
  window_id: string;
  window_start_ms: number;
  window_end_ms: number;
  // "degraded": malformed packets were rejected inside this window. Absent in older extracts.
  status?: "ok" | "degraded";
  rejected_packets?: number;
  feature_names: string[];
  nodes: GraphNode[];
  edges: GraphEdge[];
}

// One line of `flows.ndjson` written by `militantyx extract`.
export interface FlowDirection {
  packets: number;
  bytes: number;
  flags: number;
}

export interface Flow {
  capture_id: string;
  flow_id: string;
  protocol: number;
  scope: string;
  a: { ip: string; port: number };
  b: { ip: string; port: number };
  initiator: string;
  start_ns: string;
  last_ns: string;
  a_to_b: FlowDirection;
  b_to_a: FlowDirection;
  end_reason: string;
  truncated: boolean;
}

export interface FlowLookup {
  capture_id: string;
  flows: Flow[];
  missing: string[];
}

export interface Stat3 {
  mean: number | null;
  std: number | null;
  values: (number | null)[];
}

export interface ComparisonMetric extends Stat3 {
  ci_low: number | null;
  ci_high: number | null;
  ci_seed: number | null;
}

export interface ComparisonScenario {
  recall: Stat3;
  known_malicious: number;
  known_normal: number;
}

export interface ComparisonRow {
  label: string;
  variant: string;
  params: Record<string, string | number | boolean | null>;
  runs: string[];
  metrics: Record<string, ComparisonMetric>;
  by_scenario: Record<string, ComparisonScenario>;
}

export interface PairDeltaCi {
  ci_low: number;
  ci_high: number;
  valid_resamples: number;
}

export interface ComparisonPair {
  a: string;
  b: string;
  question: string;
  /** b − a, mean over seeds on the common cohort (both variants scored the host-window). */
  delta: Record<string, number | null>;
  /** Paired group-bootstrap CI of the delta (first seed); absent in older comparison files. */
  delta_ci?: Record<string, PairDeltaCi | null>;
  cohort?: "common" | "per_variant";
  common_targets?: number | null;
}

export interface Comparison {
  schema: "militantyx-comparison-v1";
  experiment: string;
  synthetic: boolean;
  fpr: number;
  seeds: number[];
  rows: ComparisonRow[];
  pairs: ComparisonPair[];
  bootstrap: {
    n_resamples: number;
    ci: number | null;
    n_groups: number;
    small_sample_warning: boolean;
  };
  notes: string[];
}

/** `/api/comparison` answers `{comparison: null}` when the results directory has no comparison.json. */
export type ComparisonResponse = Comparison | { comparison: null };

export function hasComparison(r: ComparisonResponse): r is Comparison {
  return !("comparison" in r);
}
