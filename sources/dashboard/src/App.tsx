import { api, useApi } from "./api";
import { CapturePage } from "./pages/CapturePage";
import { CapturesPage } from "./pages/CapturesPage";
import { ComparisonPage } from "./pages/ComparisonPage";
import { RunPage } from "./pages/RunPage";
import { RunsPage } from "./pages/RunsPage";
import { WindowPage } from "./pages/WindowPage";
import { hasComparison } from "./types";
import { href, type Route, useRoute } from "./router";

function Page({ route }: { route: Route }) {
  switch (route.page) {
    case "runs":
      return <RunsPage />;
    case "run":
      return <RunPage key={route.name} name={route.name} />;
    case "comparison":
      return <ComparisonPage />;
    case "captures":
      return <CapturesPage />;
    case "capture":
      return <CapturePage key={route.captureId} captureId={route.captureId} />;
    case "window":
      return <WindowPage captureId={route.captureId} windowId={route.windowId} nodeId={route.nodeId} />;
    case "not-found":
      return <p className="error">Unknown page: {route.path}</p>;
  }
}

export function App() {
  const route = useRoute();
  const meta = useApi((s) => api.meta(s), "meta");
  const info = meta.state === "ready" ? meta.data : null;
  const comparison = useApi((s) => api.comparison(s), "comparison");
  const showComparison =
    route.page === "comparison" || (comparison.state === "ready" && hasComparison(comparison.data));
  const inRuns = route.page === "runs" || route.page === "run";
  return (
    <>
      <header className="topbar">
        <a className="brand" href={href.runs()}>
          militantyx
        </a>
        <nav>
          <a href={href.runs()} aria-current={inRuns ? "page" : undefined}>
            Runs
          </a>
          {showComparison && (
            <a href={href.comparison()} aria-current={route.page === "comparison" ? "page" : undefined}>
              Comparison
            </a>
          )}
          <a href={href.captures()} aria-current={route.page === "captures" || route.page === "capture" || route.page === "window" ? "page" : undefined}>
            Captures
          </a>
        </nav>
        {info?.title && <span className="muted">{info.title}</span>}
      </header>
      {info?.synthetic && (
        <div className="banner" role="note">
          Synthetic data —{" "}
          {info.note ?? "this checks the wiring only and says nothing about detection quality on real traffic."}
        </div>
      )}
      {meta.state === "error" && (
        <div className="banner error" role="alert">
          API unavailable: {meta.error}. Start the Go server: <code>cd sources/dashboard/server && go run . --results … --extracts …</code>
        </div>
      )}
      <main>
        <Page route={route} />
      </main>
    </>
  );
}
