package main

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// stepArea integrates the curve as PrCurveChart draws it: precision of the right end.
func stepArea(points []prPoint) float64 {
	area := 0.0
	for i := 1; i < len(points); i++ {
		area += (points[i].Recall - points[i-1].Recall) * points[i].Precision
	}
	return area
}

func TestPRStepAreaEqualsAP(t *testing.T) {
	points := prPoints([]int{1, 0, 0, 1}, []float64{4, 3, 2, 1}, 200)
	if got := stepArea(points); math.Abs(got-0.75) > 1e-12 {
		t.Fatalf("area %v, want AP 0.75 (%v)", got, points)
	}
}

func TestPRDownsampleKeepsRecallLevels(t *testing.T) {
	var labels []int
	var scores []float64
	for i := 0; i < 1000; i++ { // 10 positives, each followed by 99 negatives
		label := 0
		if i%100 == 0 {
			label = 1
		}
		labels = append(labels, label)
		scores = append(scores, float64(1000-i))
	}
	full, short := prPoints(labels, scores, 5000), prPoints(labels, scores, 200)
	if len(short) > 200 || math.Abs(stepArea(full)-stepArea(short)) > 1e-12 {
		t.Fatalf("%d points, area %v vs %v", len(short), stepArea(short), stepArea(full))
	}
	if first, last := short[0], short[len(short)-1]; first.Recall != 0 || last.Recall != 1 || last.Precision != 0.01 {
		t.Fatalf("end points %v %v", first, last)
	}
}

func TestBrokenFilesAreIsolated(t *testing.T) {
	s, root := newTestServer(t)
	count := func(url, key string) int {
		return len(decode(t, get(s, url).Body.Bytes()).(map[string]any)[key].([]any))
	}
	runs, captures := count("/api/runs", "runs"), count("/api/captures", "captures")
	writeFile(t, root, "results/broken/metrics.json", "{")
	writeFile(t, root, "extracts/0_broken/graphs.json", "{}")
	writeFile(t, root, "extracts/0_broken/quality.json", "{")
	if count("/api/runs", "runs") != runs+1 || count("/api/captures", "captures") != captures+1 {
		t.Fatal("broken entries must be listed next to the readable ones")
	}
	list := decode(t, get(s, "/api/captures").Body.Bytes()).(map[string]any)["captures"].([]any)
	first := list[0].(map[string]any)
	if first["capture_id"] != nil || first["directory"] != "0_broken" || first["error"] == nil {
		t.Fatalf("got %v", first)
	}
	for url, want := range map[string]int{
		"/api/captures/cap-A": 200, "/api/runs/r1": 200, "/api/runs/broken": 500, "/api/captures/": 200, "/api/captures/none": 404,
	} {
		if rec := get(s, url); rec.Code != want {
			t.Errorf("%s: %d, want %d", url, rec.Code, want)
		}
	}
}

func TestHistogramExcludesDegraded(t *testing.T) {
	s, root := newTestServer(t)
	writeFile(t, root, "results/deg/metrics.json", `{"threshold": 1.5}`)
	writeFile(t, root, "results/deg/scores.ndjson", `{"target": true, "label": 0, "score": 1}
{"target": true, "label": 1, "score": 2}
{"target": true, "label": 0, "score": 9, "window_status": "degraded"}
`)
	got := decode(t, get(s, "/api/runs/deg/histogram?bins=2").Body.Bytes())
	want := decode(t, []byte(`{"name": "deg", "edges": [1, 1.5, 2], "threshold": 1.5, "degraded_excluded": 1,
		"counts": {"normal": [1, 0], "malicious": [0, 1], "unknown": [0, 0]}}`))
	if err := approxEqual(want, got); err != nil {
		t.Fatal(err)
	}
}

func TestCacheEvictsLeastRecentlyUsed(t *testing.T) {
	root := t.TempDir()
	d := NewDashboardData(root, "")
	d.cacheLimit = 20
	loads := map[string]int{}
	load := func(p string) {
		t.Helper()
		if _, err := d.cached(p, func(p string) (any, error) { loads[p]++; return p, nil }); err != nil {
			t.Fatal(err)
		}
	}
	a := writeFile(t, root, "a", "12345678")
	b := writeFile(t, root, "b", "12345678")
	c := writeFile(t, root, "c", "12345678")
	big := writeFile(t, root, "big", "1234567890123456789012345")
	load(a)
	load(b)
	load(a) // b is now the least recently used
	load(c)
	load(a)
	if loads[a] != 1 || len(d.cache) != 2 {
		t.Fatalf("loads %v, cached %d", loads, len(d.cache))
	}
	load(b)
	if loads[b] != 2 {
		t.Fatalf("b must have been evicted: %v", loads)
	}
	load(big)
	load(big)
	if loads[big] != 1 || len(d.cache) != 1 {
		t.Fatalf("an oversized file is cached alone: %v, cached %d", loads, len(d.cache))
	}
}
