package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// writeFixture materialises the Python-generated fixture and returns its root.
func writeFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range fixtureFiles {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range fixtureDirs {
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func newTestServer(t *testing.T) (*Server, string) {
	root := writeFixture(t)
	data := NewDashboardData(filepath.Join(root, "results"), filepath.Join(root, "extracts"))
	return NewServer(data, "", true, true), root
}

func do(s *Server, method, target, host string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func get(s *Server, target string) *httptest.ResponseRecorder {
	return do(s, http.MethodGet, target, "127.0.0.1:8765")
}

func approxEqual(a, b any) error {
	switch x := a.(type) {
	case float64:
		y, ok := b.(float64)
		if !ok {
			return fmt.Errorf("type mismatch %v vs %v", a, b)
		}
		if math.Abs(x-y) > 1e-12*math.Max(1, math.Abs(x)) {
			return fmt.Errorf("%v != %v", x, y)
		}
		return nil
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return fmt.Errorf("object mismatch %v vs %v", a, b)
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok {
				return fmt.Errorf("missing key %q", k)
			}
			if err := approxEqual(v, w); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
		return nil
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return fmt.Errorf("array mismatch (len %d vs %v)", len(x), b)
		}
		for i := range x {
			if err := approxEqual(x[i], y[i]); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
		return nil
	}
	if !reflect.DeepEqual(a, b) {
		return fmt.Errorf("%v != %v", a, b)
	}
	return nil
}

func decode(t *testing.T, body []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("invalid JSON %q: %v", body, err)
	}
	return v
}

// TestPythonGolden compares every route against output produced once by
// dashboard.py (see fixtures_test.go).
func TestPythonGolden(t *testing.T) {
	s, _ := newTestServer(t)
	for url, want := range pythonGolden {
		rec := get(s, url)
		if rec.Code != want.status {
			t.Errorf("%s: status %d, want %d (%s)", url, rec.Code, want.status, rec.Body.String())
			continue
		}
		if err := approxEqual(decode(t, []byte(want.body)), decode(t, rec.Body.Bytes())); err != nil {
			t.Errorf("%s: %v\n got: %.600s\nwant: %.600s", url, err, rec.Body.String(), want.body)
		}
	}
}

// PR points (here and in pythonGolden) come from an independent implementation:
// decreasing thresholds, so tied recall starts at its highest precision and the
// step area equals AP. dashboard.py ordered such ties the other way round.
// The histogram below was generated once with dashboard.py
// (DashboardData.pr_curve / histogram) on the r1 fixture, which has tied scores.
const wantPR = `[{"precision": 1.0, "recall": 0.0, "threshold": null}, {"precision": 1.0, "recall": 0.2, "threshold": 0.9999999999999999}, {"precision": 0.6666666666666666, "recall": 0.4, "threshold": 0.9}, {"precision": 0.6, "recall": 0.6, "threshold": 0.8}, {"precision": 0.5714285714285714, "recall": 0.8, "threshold": 0.5}, {"precision": 0.5, "recall": 0.8, "threshold": 0.3}, {"precision": 0.5555555555555556, "recall": 1.0, "threshold": 0.1}, {"precision": 0.5, "recall": 1.0, "threshold": 0.0}]`

const wantHist = `{"name": "r1", "edges": [0.0, 0.14285714285714285, 0.2857142857142857, 0.42857142857142855, 0.5714285714285714, 0.7142857142857142, 0.8571428571428571, 0.9999999999999999], "counts": {"normal": [1, 0, 1, 1, 0, 1, 1], "malicious": [1, 0, 0, 1, 0, 1, 2], "unknown": [0, 0, 1, 0, 0, 0, 0]}, "threshold": 0.5}`

func TestPRCurveHardCoded(t *testing.T) {
	s, _ := newTestServer(t)
	rec := get(s, "/api/runs/r1/pr")
	got := decode(t, rec.Body.Bytes()).(map[string]any)
	if err := approxEqual(decode(t, []byte(wantPR)), got["points"]); err != nil {
		t.Fatal(err)
	}
	if got["positives"].(float64) != 5 || got["negatives"].(float64) != 5 || got["reason"] != nil {
		t.Fatalf("unexpected header %v", got)
	}
	// Bit-exact check on the thresholds and ratios (no tolerance).
	pts := got["points"].([]any)
	if pts[1].(map[string]any)["threshold"].(float64) != 0.9999999999999999 {
		t.Fatal("threshold not preserved bit-exactly")
	}
}

func TestPRCurveReason(t *testing.T) {
	s, _ := newTestServer(t)
	got := decode(t, get(s, "/api/runs/only_normal/pr").Body.Bytes()).(map[string]any)
	if got["reason"] != "PR curve requires both normal and malicious targets" || len(got["points"].([]any)) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestPRDownsample(t *testing.T) {
	s, _ := newTestServer(t)
	got := decode(t, get(s, "/api/runs/big/pr").Body.Bytes()).(map[string]any)
	n := len(got["points"].([]any))
	if n > prMaxPoints || n < 100 {
		t.Fatalf("points = %d", n)
	}
}

func TestHistogramHardCoded(t *testing.T) {
	s, _ := newTestServer(t)
	rec := get(s, "/api/runs/r1/histogram?bins=7")
	if err := approxEqual(decode(t, []byte(wantHist)), decode(t, rec.Body.Bytes())); err != nil {
		t.Fatal(err)
	}
}

func TestLinspaceAndHistogramEdgeCases(t *testing.T) {
	e := linspace(0, 1, 11)
	if e[3] != 0.30000000000000004 || e[10] != 1 {
		t.Fatalf("linspace %v", e)
	}
	// last bin is closed on the right; values equal to an inner edge go right
	got := histogramCounts([]float64{0, 0.5, 1, 1}, []float64{0, 0.5, 1})
	if !reflect.DeepEqual(got, []int{1, 3}) {
		t.Fatalf("counts %v", got)
	}
}

func TestHealth(t *testing.T) {
	s, root := newTestServer(t)
	got := decode(t, get(s, "/api/health").Body.Bytes()).(map[string]any)
	want := map[string]any{
		"status": "ok", "title": "Synthetic", "synthetic": true, "note": "n",
		"results_root": resolvePath(filepath.Join(root, "results")), "extracts_root": resolvePath(filepath.Join(root, "extracts")),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestHeadersAndMethods(t *testing.T) {
	s, _ := newTestServer(t)
	rec := get(s, "/api/health")
	h := rec.Header()
	if h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Referrer-Policy") != "no-referrer" || h.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("headers %v", h)
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		rec := do(s, m, "/api/runs", "evil.example")
		if rec.Code != 405 || rec.Body.String() != `{"error":"Read-only server"}` {
			t.Fatalf("%s: %d %s", m, rec.Code, rec.Body.String())
		}
	}
	head := do(s, "HEAD", "/api/runs", "localhost:1")
	full := get(s, "/api/runs")
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != fmt.Sprint(full.Body.Len()) {
		t.Fatalf("HEAD %d len=%d cl=%s", head.Code, head.Body.Len(), head.Header().Get("Content-Length"))
	}
}

func TestHostCheck(t *testing.T) {
	s, _ := newTestServer(t)
	for host, want := range map[string]int{
		"127.0.0.1": 200, "127.0.0.1:80": 200, "localhost:8765": 200, "LOCALHOST": 200, "[::1]:8765": 200, "[::1]": 200,
		"evil.example": 403, "evil.example:80": 403, "": 403, "127.0.0.1.evil.example": 403,
	} {
		if rec := do(s, "GET", "/api/health", host); rec.Code != want {
			t.Errorf("host %q: %d, want %d", host, rec.Code, want)
		}
	}
	rec := do(s, "GET", "/api/health", "evil.example")
	if rec.Body.String() != `{"error":"Host not allowed"}` {
		t.Fatal(rec.Body.String())
	}
	open := NewServer(s.data, "", false, true)
	if do(open, "GET", "/api/health", "anything.example").Code != 200 {
		t.Fatal("host check should be disabled for non-loopback binds")
	}
}

func TestNaNIsServerError(t *testing.T) {
	s, _ := newTestServer(t)
	rec := httptest.NewRecorder()
	s.sendJSON(rec, httptest.NewRequest("GET", "/x", nil), 200, obj{"v": math.NaN()})
	if rec.Code != 500 {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestCacheInvalidation(t *testing.T) {
	s, root := newTestServer(t)
	p := filepath.Join(root, "results", "r1", "metrics.json")
	first := decode(t, get(s, "/api/runs/r1").Body.Bytes()).(map[string]any)["metrics"].(map[string]any)
	if first["threshold"].(float64) != 0.5 {
		t.Fatal("unexpected threshold")
	}
	if err := os.WriteFile(p, []byte(`{"threshold": 0.75}`), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(p, future, future)
	second := decode(t, get(s, "/api/runs/r1").Body.Bytes()).(map[string]any)["metrics"].(map[string]any)
	if second["threshold"].(float64) != 0.75 {
		t.Fatalf("cache not invalidated: %v", second)
	}
}

func TestNumbersRoundTrip(t *testing.T) {
	s, _ := newTestServer(t)
	body := get(s, "/api/runs/r1/observations?limit=1&sort=time").Body.String()
	if !strings.Contains(body, `"window_start_ms":1700000000000`) {
		t.Fatalf("large integer mangled: %.300s", body)
	}
	body = get(s, "/api/captures/cap-A/flows?ids=fl1").Body.String()
	if !strings.Contains(body, `"start_ns":"1700000000123456789"`) {
		t.Fatalf("%s", body)
	}
}

func TestObservationsPreserveUnknownFields(t *testing.T) {
	s, _ := newTestServer(t)
	got := decode(t, get(s, "/api/runs/r1/observations?alerts_only=1&sort=score_desc").Body.Bytes()).(map[string]any)
	items := got["items"].([]any)
	extra := items[0].(map[string]any)["extra"].(map[string]any)
	if extra["k"].(float64) != 1.5 || got["total"].(float64) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestQueryLastValueAndBlank(t *testing.T) {
	p := parseQuery("a=1&a=2&b=&c&d=x%20y+z&b=3")
	want := params{"a": "2", "b": "3", "d": "x y z"}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("%v", p)
	}
}

// ---- static ---------------------------------------------------------------------

func staticServer(t *testing.T) (*Server, string) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, "dist", rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", "<html>spa</html>")
	write("assets/app.js", "console.log(1)")
	write("assets/app.css", "a{}")
	write("favicon.ico", "ico")
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	return NewServer(NewDashboardData(root, ""), filepath.Join(root, "dist"), true, true), root
}

func TestStatic(t *testing.T) {
	s, _ := staticServer(t)
	cases := []struct {
		url    string
		status int
		ctype  string
		cache  string
		body   string
	}{
		{"/", 200, "text/html; charset=utf-8", "no-cache", "<html>spa</html>"},
		{"/runs/r1", 200, "text/html; charset=utf-8", "no-cache", "<html>spa</html>"},
		{"/assets/app.js", 200, "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", "console.log(1)"},
		{"/assets/app.css", 200, "text/css; charset=utf-8", "public, max-age=31536000, immutable", "a{}"},
		{"/favicon.ico", 200, "image/x-icon", "no-cache", "ico"},
		{"/assets/missing.js", 404, "application/json; charset=utf-8", "no-store", `{"error":"Not found"}`},
		{"/missing.png", 404, "application/json; charset=utf-8", "no-store", `{"error":"Not found"}`},
		{"/../secret.txt", 404, "application/json; charset=utf-8", "no-store", `{"error":"Not found"}`},
		{"/%2e%2e/secret.txt", 404, "application/json; charset=utf-8", "no-store", `{"error":"Not found"}`},
		{"/assets/../../secret.txt", 404, "application/json; charset=utf-8", "no-store", `{"error":"Not found"}`},
		{"/..%2fsecret.txt", 404, "application/json; charset=utf-8", "no-store", `{"error":"Not found"}`},
	}
	for _, c := range cases {
		rec := get(s, c.url)
		if rec.Code != c.status || rec.Header().Get("Content-Type") != c.ctype ||
			rec.Header().Get("Cache-Control") != c.cache || rec.Body.String() != c.body {
			t.Errorf("%s: %d %q %q %q", c.url, rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"), rec.Body.String())
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing nosniff", c.url)
		}
	}
}

func TestStaticSymlinkEscape(t *testing.T) {
	s, root := staticServer(t)
	if err := os.Symlink(filepath.Join(root, "secret.txt"), filepath.Join(root, "dist", "link.txt")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if rec := get(s, "/link.txt"); rec.Code != 404 {
		t.Fatalf("symlink escape served: %d", rec.Code)
	}
}

func TestStaticMissingIndex(t *testing.T) {
	root := t.TempDir()
	for _, static := range []string{"", root} {
		s := NewServer(NewDashboardData(root, ""), static, true, true)
		rec := get(s, "/anything")
		if rec.Code != 503 || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(rec.Body.String(), "frontend is not built") {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if get(s, "/api/health").Code != 200 {
			t.Fatal("API must still work")
		}
	}
}

func TestComparison(t *testing.T) {
	s, root := newTestServer(t)
	p := filepath.Join(root, "results", "comparison.json")
	_ = os.Remove(p)
	rec := get(s, "/api/comparison")
	body := decode(t, rec.Body.Bytes()).(map[string]any)
	if rec.Code != 200 {
		t.Fatalf("absent: %d", rec.Code)
	}
	if v, ok := body["comparison"]; !ok || v != nil {
		t.Fatalf("absent body: %v", body)
	}

	doc := `{"schema": "militantyx-comparison-v1", "experiment": "e1", "rows": [{"label": "B0", "metrics": {"recall": {"mean": 0.5, "ci_low": null}}}], "pairs": [], "notes": []}`
	if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = get(s, "/api/comparison")
	if rec.Code != 200 {
		t.Fatalf("present: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "NaN") {
		t.Fatal("NaN in output")
	}
	body = decode(t, rec.Body.Bytes()).(map[string]any)
	if body["experiment"] != "e1" || len(body["rows"].([]any)) != 1 {
		t.Fatalf("passthrough: %v", body)
	}

	bad := strings.Replace(doc, "comparison-v1", "comparison-v9", 1)
	if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(p, future, future)
	rec = get(s, "/api/comparison")
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "Failed to read data: unsupported comparison schema") {
		t.Fatalf("wrong schema: %d %s", rec.Code, rec.Body.String())
	}
}
