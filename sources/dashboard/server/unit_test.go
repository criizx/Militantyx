package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestIntParam(t *testing.T) {
	cases := []struct {
		raw     string
		want    int
		errText string
	}{
		{" 7 ", 7, ""}, {"1_0", 10, ""}, {"+3", 3, ""}, {"-1", -1, ""},
		{"x", 0, "Invalid integer for n"}, {"1.5", 0, "Invalid integer for n"}, {"_1", 0, "Invalid integer for n"},
		{"11", 0, "n must be in [-1, 10]"}, {"-2", 0, "n must be in [-1, 10]"}, {"99999999999999999999", 0, "n must be in [-1, 10]"},
	}
	for _, c := range cases {
		got, err := intParam(params{"n": c.raw}, "n", 0, -1, 10)
		if c.errText == "" {
			if err != nil || got != c.want {
				t.Errorf("%q: got %d, %v", c.raw, got, err)
			}
			continue
		}
		var ae *apiError
		if !errors.As(err, &ae) || ae.msg != c.errText || ae.status != http.StatusBadRequest {
			t.Errorf("%q: got %v, want %q", c.raw, err, c.errText)
		}
	}
}

func TestBoolParamRepr(t *testing.T) {
	_, err := boolParam(params{"f": "it's"}, "f", false)
	var ae *apiError
	if !errors.As(err, &ae) || ae.msg != `Invalid boolean for f: "it's"` {
		t.Fatal(err)
	}
}

func TestDefaultStaticDir(t *testing.T) {
	root := t.TempDir()
	mk := func(rel string) {
		t.Helper()
		dir := filepath.Join(root, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	if got := defaultStaticDir(); got != "" {
		t.Fatalf("none exist: got %q", got)
	}
	mk("work/dist")
	if got := defaultStaticDir(); got != "dist" {
		t.Fatalf("got %q", got)
	}
	mk("work/sources/dashboard/dist")
	if got := defaultStaticDir(); got != "sources/dashboard/dist" {
		t.Fatalf("got %q", got)
	}
	mk("dist") // ../dist relative to work
	if got := defaultStaticDir(); got != "../dist" {
		t.Fatalf("got %q", got)
	}
}

func TestPRCurveMatchesSklearnDocExample(t *testing.T) {
	// sklearn docs: y_true=[0,0,1,1], y_score=[0.1,0.4,0.35,0.8]
	p, r, th := precisionRecallCurve([]int{0, 0, 1, 1}, []float64{0.1, 0.4, 0.35, 0.8})
	wantP := []float64{0.5, 2.0 / 3, 0.5, 1, 1}
	wantR := []float64{1, 1, 0.5, 0.5, 0}
	wantT := []float64{0.1, 0.35, 0.4, 0.8}
	for i := range wantP {
		if p[i] != wantP[i] || r[i] != wantR[i] {
			t.Fatalf("%v %v", p, r)
		}
	}
	for i := range wantT {
		if th[i] != wantT[i] {
			t.Fatalf("%v", th)
		}
	}
}

func TestWindowDetailPassesQualityAndEdgeBytes(t *testing.T) {
	graphs := obj{"feature_names": []any{"f"}}
	g := obj{
		"window_start_ms": 0.0, "window_end_ms": 60000.0,
		"node_ids": []any{"a", "b"}, "x": []any{[]any{1.0}, []any{2.0}},
		"target_mask": []any{true, false}, "evidence_refs": []any{[]any{}, []any{}},
		"edges": []any{[]any{0.0, 1.0}}, "edge_ip_bytes": []any{1500.0},
		"status": "degraded", "rejected_packets": 2.0,
	}
	got, err := windowDetail(graphs, g, "cap", "0")
	if err != nil {
		t.Fatal(err)
	}
	edge := got["edges"].([]any)[0].(obj)
	if got["status"] != "degraded" || got["rejected_packets"] != 2.0 || edge["ip_bytes"] != 1500.0 {
		t.Fatalf("%v", got)
	}
	delete(g, "status")
	delete(g, "edge_ip_bytes")
	got, err = windowDetail(graphs, g, "cap", "0")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["status"]; ok {
		t.Fatalf("status must stay absent for older extracts: %v", got)
	}
	if _, ok := got["edges"].([]any)[0].(obj)["ip_bytes"]; ok {
		t.Fatalf("ip_bytes must stay absent for older extracts: %v", got)
	}
}
