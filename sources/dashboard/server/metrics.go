package main

import (
	"math"
	"sort"
)

// prPoint is one point of the precision/recall curve. A nil Threshold encodes
// JSON null (the synthetic recall=0 point).
type prPoint struct {
	Precision float64  `json:"precision"`
	Recall    float64  `json:"recall"`
	Threshold *float64 `json:"threshold"`
}

// linspace mirrors numpy.linspace(start, stop, num) with endpoint=True.
// Explicit float64 conversions prevent fused multiply-add so results are
// bit-identical to numpy.
func linspace(start, stop float64, num int) []float64 {
	out := make([]float64, num)
	if num == 0 {
		return out
	}
	if num == 1 {
		out[0] = start
		return out
	}
	step := (stop - start) / float64(num-1)
	for i := range out {
		out[i] = float64(float64(i)*step) + start
	}
	out[num-1] = stop
	return out
}

// precisionRecallCurve reproduces sklearn.metrics.precision_recall_curve
// (drop_intermediate=False, no truncation) for binary labels in {0, 1}.
// It returns precision and recall with len(thresholds)+1 entries (increasing
// thresholds order, ending with precision=1, recall=0) and the thresholds.
func precisionRecallCurve(labels []int, scores []float64) (precision, recall, thresholds []float64) {
	n := len(labels)
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return scores[idx[a]] > scores[idx[b]] })

	var tps, fps, thr []float64
	cum := 0.0
	for k, i := range idx {
		if labels[i] == 1 {
			cum++
		}
		if k == n-1 || scores[idx[k+1]] != scores[i] {
			tps = append(tps, cum)
			fps = append(fps, float64(1+k)-cum)
			thr = append(thr, scores[i])
		}
	}
	m := len(tps)
	if m == 0 {
		return []float64{1}, []float64{0}, nil
	}
	total := tps[m-1]
	precision = make([]float64, 0, m+1)
	recall = make([]float64, 0, m+1)
	thresholds = make([]float64, 0, m)
	for i := m - 1; i >= 0; i-- {
		ps := tps[i] + fps[i]
		p := 0.0
		if ps != 0 {
			p = tps[i] / ps
		}
		r := 1.0
		if total != 0 {
			r = tps[i] / total
		}
		precision = append(precision, p)
		recall = append(recall, r)
		thresholds = append(thresholds, thr[i])
	}
	precision = append(precision, 1)
	recall = append(recall, 0)
	return precision, recall, thresholds
}

// prPoints builds the dashboard point list: the synthetic (precision=1, recall=0,
// null) point followed by the curve in decreasing threshold order. Recall is then
// non-decreasing and the first point of every recall level has the highest
// threshold, i.e. the precision AP uses for the step that reaches this level.
func prPoints(labels []int, scores []float64, maxPoints int) []prPoint {
	precision, recall, thresholds := precisionRecallCurve(labels, scores)
	points := make([]prPoint, 0, len(thresholds)+1)
	points = append(points, prPoint{precision[len(precision)-1], 0, nil})
	for i := len(thresholds) - 1; i >= 0; i-- {
		points = append(points, prPoint{precision[i], recall[i], &thresholds[i]})
	}
	return downsample(points, maxPoints)
}

// downsample reduces the curve to at most maxPoints. Points that only lower the
// precision within one recall level do not affect the step area and go first;
// if the levels alone exceed the limit, they are sampled evenly.
func downsample(points []prPoint, maxPoints int) []prPoint {
	if len(points) <= maxPoints {
		return points
	}
	levels := make([]prPoint, 0, len(points))
	for i, p := range points {
		if i == 0 || i == len(points)-1 || p.Recall != points[i-1].Recall {
			levels = append(levels, p)
		}
	}
	if len(levels) <= maxPoints {
		return levels
	}
	var out []prPoint
	last := -1
	for _, v := range linspace(0, float64(len(levels)-1), maxPoints) {
		i := int(math.RoundToEven(v))
		if i != last { // linspace output is non-decreasing, so uniqueness is a run check
			out = append(out, levels[i])
			last = i
		}
	}
	return out
}

// histogramCounts mirrors numpy.histogram(values, bins=edges): bins are
// half-open [e_i, e_{i+1}) except the last, which is closed on the right.
func histogramCounts(values, edges []float64) []int {
	nb := len(edges) - 1
	counts := make([]int, nb)
	for _, v := range values {
		if v < edges[0] || v > edges[nb] {
			continue
		}
		if v == edges[nb] {
			counts[nb-1]++
			continue
		}
		// first edge index with edges[i] > v, minus one
		i := sort.Search(len(edges), func(k int) bool { return edges[k] > v }) - 1
		counts[i]++
	}
	return counts
}
