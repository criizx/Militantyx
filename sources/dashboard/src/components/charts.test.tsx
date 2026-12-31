import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { formatRatio, formatScore } from "../format";
import type { Histogram, PrCurve } from "../types";
import { PrCurveChart } from "./PrCurveChart";
import { ScoreHistogram } from "./ScoreHistogram";

afterEach(cleanup);

const curve = (over: Partial<PrCurve> = {}): PrCurve => ({
  name: "run",
  average_precision: 0.1234,
  positives: 5,
  negatives: 20,
  operating_point: { threshold: 0.5, precision: 0.8, recall: 0.6 },
  points: [
    { precision: 1, recall: 0, threshold: 0.9 },
    { precision: 0.8, recall: 0.6, threshold: 0.5 },
    { precision: 0.2, recall: 1, threshold: 0.1 },
  ],
  reason: null,
  ...over,
});

const hist = (over: Partial<Histogram> = {}): Histogram => ({
  name: "run",
  edges: [0, 0.5, 1],
  counts: { normal: [100, 20], malicious: [0, 7], unknown: [3, 0] },
  threshold: 0.4,
  ...over,
});

describe("PrCurveChart", () => {
  it("renders the reason instead of a chart", () => {
    const { container } = render(<PrCurveChart curve={curve({ reason: "no positives", points: [] })} />);
    expect(screen.getByText("no positives")).toBeTruthy();
    expect(container.querySelector("svg")).toBeNull();
  });

  it("renders svg with operating point title and caption", () => {
    const { container } = render(<PrCurveChart curve={curve()} />);
    expect(screen.getByRole("img", { name: "Precision–recall curve" })).toBeTruthy();
    expect(container.querySelector("circle title")?.textContent).toBe("threshold 0.5, P 0.800, R 0.600");
    expect(screen.getByText(/AP = 0\.123/)).toBeTruthy();
    expect(screen.getByText(/P\/N = 5\/20/)).toBeTruthy();
    expect(screen.getByText("random")).toBeTruthy();
  });

  it("omits operating point when null and shows AP undefined", () => {
    const { container } = render(
      <PrCurveChart
        curve={curve({ average_precision: null, operating_point: { threshold: null, precision: null, recall: null } })}
      />,
    );
    expect(container.querySelector("circle")).toBeNull();
    expect(screen.getByText(/AP undefined/)).toBeTruthy();
  });
});

describe("ScoreHistogram", () => {
  it("shows the empty state", () => {
    render(<ScoreHistogram histogram={hist({ edges: [] })} />);
    expect(screen.getByText("No scored target observations")).toBeTruthy();
  });

  it("says how many degraded targets are left out", () => {
    render(<ScoreHistogram histogram={hist({ degraded_excluded: 4 })} />);
    expect(screen.getByText(/^4 target\(s\) in degraded windows/)).toBeTruthy();
  });

  it("shows legend totals and unknown (−1)", () => {
    render(<ScoreHistogram histogram={hist()} />);
    expect(screen.getByText("normal 120")).toBeTruthy();
    expect(screen.getByText("malicious 7")).toBeTruthy();
    expect(screen.getByText("unknown (−1) 3")).toBeTruthy();
  });

  it("draws the threshold line only when threshold is non-null", () => {
    const a = render(<ScoreHistogram histogram={hist()} />);
    expect(a.container.querySelector(".threshold-line")).not.toBeNull();
    expect(screen.getByText("threshold")).toBeTruthy();
    a.unmount();
    const b = render(<ScoreHistogram histogram={hist({ threshold: null })} />);
    expect(b.container.querySelector(".threshold-line")).toBeNull();
  });

  it("does not crash with all-zero counts", () => {
    const { container } = render(
      <ScoreHistogram histogram={hist({ counts: { normal: [0, 0], malicious: [0, 0], unknown: [0, 0] } })} />,
    );
    expect(container.querySelector("svg")).not.toBeNull();
  });
});

describe("format", () => {
  it("formatScore", () => {
    expect(formatScore(null)).toBe("—");
    expect(formatScore(undefined)).toBe("—");
    expect(formatScore(0)).toBe("0");
    expect(formatScore(0.5)).toBe("0.5");
    expect(formatScore(0.12345)).toBe("0.123");
    expect(formatScore(12.5)).toBe("12.5");
    expect(formatScore(100)).toBe("100");
    expect(formatScore(1234)).toBe("1.23e+3");
    expect(formatScore(0.0001234)).toBe("1.23e-4");
    expect(formatScore(-2000)).toBe("-2.00e+3");
  });

  it("formatRatio", () => {
    expect(formatRatio(null)).toBe("—");
    expect(formatRatio(0.12345)).toBe("0.123");
    expect(formatRatio(1, 2)).toBe("1.00");
  });
});

describe("PrCurveChart step direction", () => {
  it("uses the precision of the right end of each recall interval (matches AP)", () => {
    const { container } = render(
      <PrCurveChart
        curve={{
          name: "tied",
          average_precision: 0.25,
          positives: 1,
          negatives: 3,
          operating_point: { threshold: null, precision: null, recall: null },
          points: [
            { precision: 1, recall: 0, threshold: null },
            { precision: 0.25, recall: 1, threshold: 0.5 },
          ],
          reason: null,
        }}
      />,
    );
    const d = container.querySelector(".pr-line")!.getAttribute("d")!;
    const [, v, h] = d.split(" ").filter((t) => /^[MVH]/.test(t)).map((t) => t[0]);
    expect(d.startsWith("M")).toBe(true);
    expect([v, h]).toEqual(["V", "H"]);
  });
});
