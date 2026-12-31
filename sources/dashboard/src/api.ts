import { useEffect, useState } from "react";
import type {
  BrokenCapture,
  BrokenRun,
  CaptureDetail,
  CaptureSummary,
  ComparisonResponse,
  FlowLookup,
  Histogram,
  Meta,
  ObservationPage,
  ObservationQuery,
  PrCurve,
  RunMetrics,
  RunSummary,
  WindowGraph,
} from "./types";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal, headers: { Accept: "application/json" } });
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    throw new ApiError(response.status, `Invalid JSON from ${path}`);
  }
  if (!response.ok) {
    const message =
      body && typeof body === "object" && "error" in body
        ? String((body as { error: unknown }).error)
        : `HTTP ${response.status}`;
    throw new ApiError(response.status, message);
  }
  return body as T;
}

const enc = encodeURIComponent;

function query(params: object): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export const api = {
  meta: (s?: AbortSignal) => get<Meta>("/api/health", s),
  comparison: (s?: AbortSignal) => get<ComparisonResponse>("/api/comparison", s),
  runs: (s?: AbortSignal) => get<{ runs: (RunSummary | BrokenRun)[] }>("/api/runs", s),
  run: (name: string, s?: AbortSignal) =>
    get<{ name: string; metrics: RunMetrics }>(`/api/runs/${enc(name)}`, s),
  pr: (name: string, s?: AbortSignal) => get<PrCurve>(`/api/runs/${enc(name)}/pr`, s),
  histogram: (name: string, bins: number, s?: AbortSignal) =>
    get<Histogram>(`/api/runs/${enc(name)}/histogram${query({ bins })}`, s),
  observations: (name: string, q: ObservationQuery, s?: AbortSignal) =>
    get<ObservationPage>(`/api/runs/${enc(name)}/observations${query(q)}`, s),
  captures: (s?: AbortSignal) => get<{ captures: (CaptureSummary | BrokenCapture)[] }>("/api/captures", s),
  capture: (id: string, s?: AbortSignal) => get<CaptureDetail>(`/api/captures/${enc(id)}`, s),
  window: (id: string, windowId: string, s?: AbortSignal) =>
    get<WindowGraph>(`/api/captures/${enc(id)}/windows/${enc(windowId)}`, s),
  flows: (id: string, ids: string[], s?: AbortSignal) =>
    get<FlowLookup>(`/api/captures/${enc(id)}/flows${query({ ids: ids.join(",") })}`, s),
};

export type Loadable<T> =
  | { state: "loading" }
  | { state: "error"; error: string; status?: number }
  | { state: "ready"; data: T };

/** Runs `load` whenever `key` changes; aborts the previous request. */
export function useApi<T>(load: (signal: AbortSignal) => Promise<T>, key: string): Loadable<T> {
  const [value, setValue] = useState<Loadable<T>>({ state: "loading" });
  useEffect(() => {
    const controller = new AbortController();
    setValue({ state: "loading" });
    load(controller.signal).then(
      (data) => setValue({ state: "ready", data }),
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setValue({
          state: "error",
          error: error instanceof Error ? error.message : String(error),
          status: error instanceof ApiError ? error.status : undefined,
        });
      },
    );
    return () => controller.abort();
    // `load` is recreated every render; `key` captures its inputs.
  }, [key]);
  return value;
}
