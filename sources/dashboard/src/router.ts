import { useEffect, useState } from "react";

export type Route =
  | { page: "runs" }
  | { page: "run"; name: string }
  | { page: "comparison" }
  | { page: "captures" }
  | { page: "capture"; captureId: string }
  | { page: "window"; captureId: string; windowId: string; nodeId: string | null }
  | { page: "not-found"; path: string };

/** Parses `#/...` hash routes. Hash routing keeps the server a dumb static host. */
export function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#/, "") || "/";
  const [path = "/", search = ""] = raw.split("?", 2);
  let parts: string[];
  try {
    parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  } catch {
    return { page: "not-found", path };
  }
  const params = new URLSearchParams(search);
  if (parts.length === 0) return { page: "runs" };
  if (parts[0] === "runs" && parts.length === 2) return { page: "run", name: parts[1]! };
  if (parts[0] === "comparison" && parts.length === 1) return { page: "comparison" };
  if (parts[0] === "captures") {
    if (parts.length === 1) return { page: "captures" };
    if (parts.length === 2) return { page: "capture", captureId: parts[1]! };
    if (parts.length === 4 && parts[2] === "windows")
      return {
        page: "window",
        captureId: parts[1]!,
        windowId: parts[3]!,
        nodeId: params.get("node"),
      };
  }
  return { page: "not-found", path };
}

const enc = encodeURIComponent;

export const href = {
  runs: () => "#/",
  run: (name: string) => `#/runs/${enc(name)}`,
  comparison: () => "#/comparison",
  captures: () => "#/captures",
  capture: (id: string) => `#/captures/${enc(id)}`,
  window: (id: string, windowId: string, nodeId?: string) =>
    `#/captures/${enc(id)}/windows/${enc(windowId)}${nodeId ? `?node=${enc(nodeId)}` : ""}`,
};

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}
