package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

const (
	defaultLimit = 50
	maxLimit     = 500
	prMaxPoints  = 200
	maxFlowIDs   = 500
	metaFile     = "dashboard_meta.json"

	comparisonFile   = "comparison.json"
	comparisonSchema = "militantyx-comparison-v1"
)

// apiError is an expected, client-visible error carrying its own HTTP status.
// Data methods return it as an ordinary error; the HTTP layer maps it with
// errors.As. Any other error becomes a 500 "Failed to read data".
type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func apiErrorf(status int, format string, args ...any) error {
	return &apiError{status, fmt.Sprintf(format, args...)}
}

type obj = map[string]any

// ---- generic JSON helpers (Python truthiness / get semantics) ----------------

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		return err != nil || f != 0
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	}
	return true
}

func asObj(v any) (obj, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object, got %T", v)
	}
	return m, nil
}

func asList(v any) ([]any, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON array, got %T", v)
	}
	return l, nil
}

// getOr returns m[key], or def when the key is missing (Python dict.get(key, def)).
func getOr(m obj, key string, def any) any {
	if v, ok := m[key]; ok {
		return v
	}
	return def
}

func orValue(a, b any) any {
	if truthy(a) {
		return a
	}
	return b
}

func toFloat(v any) (float64, error) {
	switch t := v.(type) {
	case json.Number:
		return strconv.ParseFloat(string(t), 64)
	case bool:
		if t {
			return 1, nil
		}
		return 0, nil
	}
	return 0, fmt.Errorf("cannot convert %T to float", v)
}

// numEquals is Python's `v == want` for an integer want (1 == 1.0 == True).
func numEquals(v any, want int) bool {
	switch t := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		return err == nil && f == float64(want)
	case bool:
		return want == 0 && !t || want == 1 && t
	}
	return false
}

func strEquals(v any, want string) bool {
	s, ok := v.(string)
	return ok && s == want
}

// pyStr approximates Python's str() for the values node_id may hold.
func pyStr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return t
	case json.Number:
		return string(t)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// cmpAny orders strings with strings and numbers with numbers (Python raises
// TypeError for mixed types, which surfaces here as an error and HTTP 500).
func cmpAny(a, b any) (int, error) {
	if sa, ok := a.(string); ok {
		if sb, ok := b.(string); ok {
			return strings.Compare(sa, sb), nil
		}
	}
	na, oka := a.(json.Number)
	nb, okb := b.(json.Number)
	if !oka || !okb {
		return 0, fmt.Errorf("cannot compare %T and %T", a, b)
	}
	ia, ea := strconv.ParseInt(string(na), 10, 64)
	ib, eb := strconv.ParseInt(string(nb), 10, 64)
	if ea == nil && eb == nil {
		switch {
		case ia < ib:
			return -1, nil
		case ia > ib:
			return 1, nil
		}
		return 0, nil
	}
	fa, err := toFloat(na)
	if err != nil {
		return 0, err
	}
	fb, err := toFloat(nb)
	if err != nil {
		return 0, err
	}
	switch {
	case fa < fb:
		return -1, nil
	case fa > fb:
		return 1, nil
	}
	return 0, nil
}

// ---- query params ---------------------------------------------------------------

type params map[string]string

func (p params) get(name string) (string, bool) {
	v, ok := p[name]
	return v, ok
}

func pyRepr(s string) string {
	quote := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == rune(quote) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r == utf8.RuneError:
			b.WriteString(`�`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

func boolParam(p params, name string, def bool) (bool, error) {
	raw, ok := p.get(name)
	if !ok {
		return def, nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true, nil
	case "0", "false", "no":
		return false, nil
	}
	return false, apiErrorf(http.StatusBadRequest, "Invalid boolean for %s: %s", name, pyRepr(raw))
}

var pyIntRE = regexp.MustCompile(`^[+-]?[0-9]+(_[0-9]+)*$`)

// intParam parses an optional bounded integer query parameter (Python int() syntax).
func intParam(p params, name string, def, minimum, maximum int) (int, error) {
	raw, ok := p.get(name)
	if !ok {
		return def, nil
	}
	s := strings.TrimSpace(raw)
	if !pyIntRE.MatchString(s) {
		return 0, apiErrorf(http.StatusBadRequest, "Invalid integer for %s", name)
	}
	v, _ := new(big.Int).SetString(strings.ReplaceAll(s, "_", ""), 10)
	if v.Cmp(big.NewInt(int64(minimum))) < 0 || v.Cmp(big.NewInt(int64(maximum))) > 0 {
		return 0, apiErrorf(http.StatusBadRequest, "%s must be in [%d, %d]", name, minimum, maximum)
	}
	return int(v.Int64()), nil
}

// ---- data layer -------------------------------------------------------------------

type stamp struct {
	mtime int64
	size  int64
}

type cacheEntry struct {
	stamp stamp
	value any
	used  uint64 // DashboardData.tick of the last access
}

// maxCacheBytes bounds the total size of the source files kept parsed in memory
// (parsed JSON takes several times more). A single larger file is still cached,
// but alone.
const maxCacheBytes = 256 << 20

// DashboardData lazily loads and caches result/extract files, invalidating on
// (mtime, size) change and evicting the least recently used ones over cacheLimit.
type DashboardData struct {
	resultsRoot  string // "" when unset
	extractsRoot string

	mu         sync.Mutex
	cache      map[string]cacheEntry
	cacheLimit int64
	tick       uint64
}

func resolvePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	return abs
}

func NewDashboardData(results, extracts string) *DashboardData {
	d := &DashboardData{cache: map[string]cacheEntry{}, cacheLimit: maxCacheBytes}
	if results != "" {
		d.resultsRoot = resolvePath(results)
	}
	if extracts != "" {
		d.extractsRoot = resolvePath(extracts)
	}
	return d
}

func (d *DashboardData) cached(path string, loader func(string) (any, error)) (any, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	s := stamp{st.ModTime().UnixNano(), st.Size()}
	d.mu.Lock()
	hit, ok := d.cache[path]
	if ok && hit.stamp == s {
		d.tick++
		hit.used = d.tick
		d.cache[path] = hit
		d.mu.Unlock()
		return hit.value, nil
	}
	// Make room before loading, so the old and the new data are not both held at the peak.
	delete(d.cache, path)
	d.evictFor(s.size)
	d.mu.Unlock()
	v, err := loader(path)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.cache, path) // a concurrent request may have loaded it too
	d.evictFor(s.size)
	d.tick++
	d.cache[path] = cacheEntry{s, v, d.tick}
	return v, nil
}

// evictFor drops least recently used entries until size more bytes fit into the
// limit or the cache is empty. The caller holds d.mu.
func (d *DashboardData) evictFor(size int64) {
	total := size
	for _, e := range d.cache {
		total += e.stamp.size
	}
	for total > d.cacheLimit && len(d.cache) > 0 {
		oldest := ""
		for path, e := range d.cache {
			if oldest == "" || e.used < d.cache[oldest].used {
				oldest = path
			}
		}
		total -= d.cache[oldest].stamp.size
		delete(d.cache, oldest)
	}
}

func decodeJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("extra data after JSON document")
	}
	return v, nil
}

func readUTF8(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%s is not valid UTF-8", filepath.Base(path))
	}
	return data, nil
}

func loadJSON(path string) (any, error) {
	data, err := readUTF8(path)
	if err != nil {
		return nil, err
	}
	return decodeJSON(data)
}

func loadNDJSON(path string) (any, error) {
	data, err := readUTF8(path)
	if err != nil {
		return nil, err
	}
	text := string(data)
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	rows := []any{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			row, err := decodeJSON([]byte(line))
			if err != nil {
				return nil, err
			}
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func isFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func sortedSubdirs(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Meta implements /api/health.
func (d *DashboardData) Meta() (obj, error) {
	meta := obj{}
	if d.resultsRoot != "" {
		p := filepath.Join(d.resultsRoot, metaFile)
		if isFile(p) {
			v, err := d.cached(p, loadJSON)
			if err != nil {
				return nil, err
			}
			if m, ok := v.(map[string]any); ok {
				meta = m
			}
		}
	}
	return obj{
		"status":        "ok",
		"results_root":  nilIfEmpty(d.resultsRoot),
		"extracts_root": nilIfEmpty(d.extractsRoot),
		"title":         meta["title"],
		"synthetic":     truthy(meta["synthetic"]),
		"note":          meta["note"],
	}, nil
}

// Comparison implements /api/comparison: comparison.json passed through, or
// {"comparison": null} when the results directory has none.
func (d *DashboardData) Comparison() (obj, error) {
	if d.resultsRoot == "" {
		return obj{"comparison": nil}, nil
	}
	p := filepath.Join(d.resultsRoot, comparisonFile)
	if !isFile(p) {
		return obj{"comparison": nil}, nil
	}
	v, err := d.cached(p, loadJSON)
	if err != nil {
		return nil, err
	}
	m, err := asObj(v)
	if err != nil {
		return nil, err
	}
	if schema, _ := m["schema"].(string); schema != comparisonSchema {
		return nil, fmt.Errorf("unsupported comparison schema %v", m["schema"])
	}
	return m, nil
}

// ---- runs ----------------------------------------------------------------------------

func (d *DashboardData) runDirs() ([]string, error) {
	if d.resultsRoot == "" || !isDir(d.resultsRoot) {
		return nil, nil
	}
	names, err := sortedSubdirs(d.resultsRoot)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		p := filepath.Join(d.resultsRoot, n)
		if isDir(p) && nameRE.MatchString(n) && isFile(filepath.Join(p, "metrics.json")) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (d *DashboardData) runDir(name string) (string, error) {
	if d.resultsRoot == "" || !nameRE.MatchString(name) {
		return "", apiErrorf(http.StatusNotFound, "Unknown run: %s", name)
	}
	p := filepath.Join(d.resultsRoot, name)
	if !isFile(filepath.Join(p, "metrics.json")) {
		return "", apiErrorf(http.StatusNotFound, "Unknown run: %s", name)
	}
	return p, nil
}

func (d *DashboardData) metrics(name string) (any, error) {
	dir, err := d.runDir(name)
	if err != nil {
		return nil, err
	}
	return d.cached(filepath.Join(dir, "metrics.json"), loadJSON)
}

func (d *DashboardData) records(name string) ([]any, error) {
	dir, err := d.runDir(name)
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "scores.ndjson")
	if !isFile(p) {
		return []any{}, nil
	}
	v, err := d.cached(p, loadNDJSON)
	if err != nil {
		return nil, err
	}
	return asList(v)
}

// ListRuns implements /api/runs. A run whose metrics.json cannot be read (e.g. it
// is still being written) is listed with an "error" and does not hide the others.
func (d *DashboardData) ListRuns() (obj, error) {
	runs := []any{}
	names, err := d.runDirs()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		run, err := d.runSummary(name)
		if err != nil {
			run = obj{"name": name, "error": "Failed to read metrics.json: " + err.Error()}
		}
		runs = append(runs, run)
	}
	return obj{"runs": runs}, nil
}

func (d *DashboardData) runSummary(name string) (obj, error) {
	path := filepath.Join(d.resultsRoot, name)
	mv, err := d.cached(filepath.Join(path, "metrics.json"), loadJSON)
	if err != nil {
		return nil, err
	}
	metrics, err := asObj(mv)
	if err != nil {
		return nil, err
	}
	baseline := obj{}
	if b := metrics["baseline"]; truthy(b) {
		if baseline, err = asObj(b); err != nil {
			return nil, err
		}
	}
	var method any
	if m := baseline["method"]; truthy(m) {
		method = m
	} else if truthy(metrics["variant"]) {
		method = "GraphAutoencoder"
	}
	scenarios := []string{}
	if bs := metrics["by_scenario"]; truthy(bs) {
		bso, err := asObj(bs)
		if err != nil {
			return nil, err
		}
		for k := range bso {
			scenarios = append(scenarios, k)
		}
		sort.Strings(scenarios)
	}
	return obj{
		"name":                               name,
		"variant":                            orValue(baseline["variant"], metrics["variant"]),
		"method":                             method,
		"threshold":                          metrics["threshold"],
		"average_precision":                  metrics["average_precision"],
		"precision":                          metrics["precision"],
		"recall":                             metrics["recall"],
		"f1":                                 metrics["f1"],
		"false_alerts_per_benign_node_hour":  metrics["false_alerts_per_benign_node_hour"],
		"tp":                                 metrics["tp"],
		"fp":                                 metrics["fp"],
		"fn":                                 metrics["fn"],
		"tn":                                 metrics["tn"],
		"target_observations":                metrics["target_observations"],
		"scored_target_observations":         metrics["scored_target_observations"],
		"not_applicable_target_observations": getOr(metrics, "not_applicable_target_observations", json.Number("0")),
		"unknown_target_labels":              metrics["unknown_target_labels"],
		"undefined_metric_reasons":           getOr(metrics, "undefined_metric_reasons", obj{}),
		"scenarios":                          scenarios,
		"has_scores":                         isFile(filepath.Join(path, "scores.ndjson")),
	}, nil
}

func (d *DashboardData) RunMetrics(name string) (obj, error) {
	m, err := d.metrics(name)
	if err != nil {
		return nil, err
	}
	return obj{"name": name, "metrics": m}, nil
}

func isScoredTarget(r obj) bool {
	return truthy(r["target"]) && strEquals(getOr(r, "status", "scored"), "scored") && r["score"] != nil
}

func isDegraded(r obj) bool {
	return strEquals(getOr(r, "window_status", "ok"), "degraded")
}

// scoredTargets returns the run's scored target records.
func (d *DashboardData) scoredTargets(name string) ([]obj, error) {
	records, err := d.records(name)
	if err != nil {
		return nil, err
	}
	var out []obj
	for _, rec := range records {
		r, err := asObj(rec)
		if err != nil {
			return nil, err
		}
		if isScoredTarget(r) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (d *DashboardData) PRCurve(name string) (obj, error) {
	mv, err := d.metrics(name)
	if err != nil {
		return nil, err
	}
	metrics, err := asObj(mv)
	if err != nil {
		return nil, err
	}
	targets, err := d.scoredTargets(name)
	if err != nil {
		return nil, err
	}
	var labels []int
	var scores []float64
	positives, negatives := 0, 0
	for _, r := range targets {
		// Degraded windows are outside the main evaluation (as in evaluate.py's AP).
		if isDegraded(r) {
			continue
		}
		label := -2
		if numEquals(r["label"], 0) {
			label = 0
		} else if numEquals(r["label"], 1) {
			label = 1
		}
		if label < 0 {
			continue
		}
		score, err := toFloat(r["score"])
		if err != nil {
			return nil, err
		}
		labels = append(labels, label)
		scores = append(scores, score)
		if label == 1 {
			positives++
		} else {
			negatives++
		}
	}
	result := obj{
		"name":              name,
		"average_precision": metrics["average_precision"],
		"positives":         positives,
		"negatives":         negatives,
		"operating_point": obj{
			"threshold": metrics["threshold"],
			"precision": metrics["precision"],
			"recall":    metrics["recall"],
		},
		"points": []prPoint{},
		"reason": nil,
	}
	if positives == 0 || negatives == 0 {
		result["reason"] = "PR curve requires both normal and malicious targets"
		return result, nil
	}
	result["points"] = prPoints(labels, scores, prMaxPoints)
	return result, nil
}

func (d *DashboardData) Histogram(name string, p params) (obj, error) {
	bins, err := intParam(p, "bins", 30, 2, 200)
	if err != nil {
		return nil, err
	}
	mv, err := d.metrics(name)
	if err != nil {
		return nil, err
	}
	metrics, err := asObj(mv)
	if err != nil {
		return nil, err
	}
	scored, err := d.scoredTargets(name)
	if err != nil {
		return nil, err
	}
	// Same cohort as the PR curve and the main metrics; the exclusion is reported, not silent.
	targets := make([]obj, 0, len(scored))
	for _, r := range scored {
		if !isDegraded(r) {
			targets = append(targets, r)
		}
	}
	respond := func(result obj) (obj, error) {
		if n := len(scored) - len(targets); n > 0 {
			result["degraded_excluded"] = n
		}
		return result, nil
	}
	if len(targets) == 0 {
		return respond(obj{
			"name":      name,
			"edges":     []float64{},
			"counts":    obj{"normal": []int{}, "malicious": []int{}, "unknown": []int{}},
			"threshold": metrics["threshold"],
		})
	}
	targetScores := make([]float64, len(targets))
	for i, r := range targets {
		if targetScores[i], err = toFloat(r["score"]); err != nil {
			return nil, err
		}
	}
	lo, hi := targetScores[0], targetScores[0]
	for _, s := range targetScores {
		lo, hi = min(lo, s), max(hi, s)
	}
	threshold := metrics["threshold"]
	if threshold != nil {
		t, err := toFloat(threshold)
		if err != nil {
			return nil, err
		}
		lo, hi = min(lo, t), max(hi, t)
	}
	if lo == hi {
		lo, hi = lo-0.5, hi+0.5
	}
	edges := linspace(lo, hi, bins+1)
	counts := obj{}
	for _, kv := range []struct {
		key   string
		label int
	}{{"normal", 0}, {"malicious", 1}, {"unknown", -1}} {
		subset := []float64{}
		for i, r := range targets {
			if numEquals(r["label"], kv.label) {
				subset = append(subset, targetScores[i])
			}
		}
		counts[kv.key] = histogramCounts(subset, edges)
	}
	return respond(obj{"name": name, "edges": edges, "counts": counts, "threshold": threshold})
}

func (d *DashboardData) Observations(name string, p params) (obj, error) {
	records, err := d.records(name)
	if err != nil {
		return nil, err
	}
	targetsMode := "only"
	if v, ok := p.get("targets"); ok {
		targetsMode = v
	}
	if targetsMode != "only" && targetsMode != "all" {
		return nil, apiErrorf(http.StatusBadRequest, "targets must be 'only' or 'all'")
	}
	alertsOnly, err := boolParam(p, "alerts_only", false)
	if err != nil {
		return nil, err
	}
	scenario, hasScenario := p.get("scenario")
	status, hasStatus := p.get("status")
	captureID, hasCapture := p.get("capture_id")
	windowID, hasWindow := p.get("window_id")
	query := strings.ToLower(strings.TrimSpace(p["q"]))
	label, hasLabel := 0, false
	if _, ok := p.get("label"); ok {
		if label, err = intParam(p, "label", 0, -1, 1); err != nil {
			return nil, err
		}
		hasLabel = true
	}
	sortMode := "score_desc"
	if v, ok := p.get("sort"); ok {
		sortMode = v
	}
	if sortMode != "score_desc" && sortMode != "score_asc" && sortMode != "time" {
		return nil, apiErrorf(http.StatusBadRequest, "Invalid sort")
	}
	limit, err := intParam(p, "limit", defaultLimit, 1, maxLimit)
	if err != nil {
		return nil, err
	}
	offset, err := intParam(p, "offset", 0, 0, 1_000_000_000)
	if err != nil {
		return nil, err
	}

	selected := []obj{}
	for _, rec := range records {
		r, err := asObj(rec)
		if err != nil {
			return nil, err
		}
		switch {
		case targetsMode == "only" && !truthy(r["target"]),
			alertsOnly && !truthy(r["alert"]),
			hasScenario && !strEquals(r["scenario"], scenario),
			hasStatus && !strEquals(getOr(r, "status", "scored"), status),
			hasCapture && !strEquals(r["capture_id"], captureID),
			hasWindow && !strEquals(r["window_id"], windowID),
			hasLabel && !numEquals(r["label"], label),
			query != "" && !strings.Contains(strings.ToLower(pyStr(getOr(r, "node_id", ""))), query):
			continue
		}
		selected = append(selected, r)
	}

	// sort.SliceStable comparators cannot return errors, so the first failure
	// is recorded and reported after sorting.
	var sortErr error
	cmp := func(a, b any) int {
		c, err := cmpAny(a, b)
		if err != nil && sortErr == nil {
			sortErr = err
		}
		return c
	}
	zero := json.Number("0")
	tail := func(a, b obj) int {
		if c := cmp(getOr(a, "capture_id", ""), getOr(b, "capture_id", "")); c != 0 {
			return c
		}
		if c := cmp(getOr(a, "window_start_ms", zero), getOr(b, "window_start_ms", zero)); c != 0 {
			return c
		}
		return cmp(getOr(a, "node_id", ""), getOr(b, "node_id", ""))
	}
	if sortMode == "time" {
		sort.SliceStable(selected, func(i, j int) bool { return tail(selected[i], selected[j]) < 0 })
	} else {
		sign := -1.0
		if sortMode == "score_asc" {
			sign = 1.0
		}
		type key struct {
			none bool
			val  float64
		}
		keyOf := func(r obj) (key, error) {
			if r["score"] == nil {
				return key{true, 0}, nil
			}
			f, err := toFloat(r["score"])
			return key{false, sign * f}, err
		}
		// Precompute sort keys so score conversion errors surface before sorting.
		type item struct {
			r obj
			k key
		}
		items := make([]item, len(selected))
		for i, r := range selected {
			k, err := keyOf(r)
			if err != nil {
				return nil, err
			}
			items[i] = item{r, k}
		}
		sort.SliceStable(items, func(i, j int) bool {
			ki, kj := items[i].k, items[j].k
			if ki.none != kj.none {
				return !ki.none
			}
			if ki.val != kj.val {
				return ki.val < kj.val
			}
			return tail(items[i].r, items[j].r) < 0
		})
		for i := range items {
			selected[i] = items[i].r
		}
	}
	if sortErr != nil {
		return nil, sortErr
	}
	end := min(offset+limit, len(selected))
	items := []any{}
	if offset < len(selected) {
		for _, r := range selected[offset:end] {
			items = append(items, r)
		}
	}
	return obj{"name": name, "total": len(selected), "offset": offset, "limit": limit, "items": items}, nil
}

// ---- captures ----------------------------------------------------------------------------

type captureEntry struct {
	id  string
	dir string // absolute path
	err error  // set when the capture id cannot be determined; id is then ""
}

// captureIndex returns captures in directory-name order (first directory wins
// for duplicate capture ids). An unreadable directory yields an entry with err
// set, so one broken extract does not hide the others.
func (d *DashboardData) captureIndex() ([]captureEntry, error) {
	var index []captureEntry
	if d.extractsRoot == "" || !isDir(d.extractsRoot) {
		return index, nil
	}
	names, err := sortedSubdirs(d.extractsRoot)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, n := range names {
		path := filepath.Join(d.extractsRoot, n)
		if !isDir(path) || !isFile(filepath.Join(path, "graphs.json")) {
			continue
		}
		id, err := d.captureID(path)
		if err != nil {
			index = append(index, captureEntry{dir: path, err: err})
			continue
		}
		if id != "" && !seen[id] {
			seen[id] = true
			index = append(index, captureEntry{id: id, dir: path})
		}
	}
	return index, nil
}

// captureID reads the capture id from quality.json or, without one, from the
// first graph. It returns "" when neither file names the capture.
func (d *DashboardData) captureID(path string) (string, error) {
	quality, err := d.quality(path)
	if err != nil {
		return "", fmt.Errorf("quality.json: %w", err)
	}
	if quality != nil {
		q, err := asObj(quality)
		if err != nil {
			return "", fmt.Errorf("quality.json: %w", err)
		}
		if truthy(q["capture_id"]) {
			id, _ := q["capture_id"].(string)
			return id, nil
		}
	}
	graphs, err := d.graphs(path)
	if err != nil {
		return "", fmt.Errorf("graphs.json: %w", err)
	}
	if !truthy(graphs["graphs"]) {
		return "", nil
	}
	list, err := asList(graphs["graphs"])
	if err != nil {
		return "", fmt.Errorf("graphs.json: %w", err)
	}
	first, err := asObj(list[0])
	if err != nil {
		return "", fmt.Errorf("graphs.json: %w", err)
	}
	id, _ := first["capture_id"].(string)
	return id, nil
}

// graphs loads graphs.json from a capture directory.
func (d *DashboardData) graphs(path string) (obj, error) {
	v, err := d.cached(filepath.Join(path, "graphs.json"), loadJSON)
	if err != nil {
		return nil, err
	}
	return asObj(v)
}

func (d *DashboardData) captureDir(captureID string) (string, error) {
	index, err := d.captureIndex()
	if err != nil {
		return "", err
	}
	for _, e := range index {
		if e.err == nil && e.id == captureID {
			return e.dir, nil
		}
	}
	return "", apiErrorf(http.StatusNotFound, "Unknown capture: %s", captureID)
}

// quality returns the parsed quality.json or nil when absent.
func (d *DashboardData) quality(path string) (any, error) {
	qp := filepath.Join(path, "quality.json")
	if !isFile(qp) {
		return nil, nil
	}
	return d.cached(qp, loadJSON)
}

func (d *DashboardData) ListCaptures() (obj, error) {
	captures := []any{}
	index, err := d.captureIndex()
	if err != nil {
		return nil, err
	}
	for _, e := range index {
		if e.err != nil {
			captures = append(captures, obj{
				"capture_id": nil, "directory": filepath.Base(e.dir), "has_quality": false,
				"error": "Failed to read " + e.err.Error(),
			})
			continue
		}
		q, err := d.quality(e.dir)
		if err != nil {
			return nil, err
		}
		qm := obj{}
		if truthy(q) {
			if qm, err = asObj(q); err != nil {
				return nil, err
			}
		}
		captures = append(captures, obj{
			"capture_id":                 e.id,
			"directory":                  filepath.Base(e.dir),
			"records":                    qm["records"],
			"accepted":                   qm["accepted"],
			"rejected":                   qm["rejected"],
			"outside_scope":              qm["outside_scope"],
			"payload_truncated":          qm["payload_truncated"],
			"flows_total":                qm["flows_total"],
			"windows_emitted":            qm["windows_emitted"],
			"windows_skipped_no_targets": qm["windows_skipped_no_targets"],
			"has_quality":                truthy(q),
		})
	}
	return obj{"captures": captures}, nil
}

func graphList(graphs obj) ([]any, error) {
	if g, ok := graphs["graphs"]; ok {
		return asList(g)
	}
	return nil, nil
}

func (d *DashboardData) Capture(captureID string) (obj, error) {
	path, err := d.captureDir(captureID)
	if err != nil {
		return nil, err
	}
	graphs, err := d.graphs(path)
	if err != nil {
		return nil, err
	}
	list, err := graphList(graphs)
	if err != nil {
		return nil, err
	}
	windows := []any{}
	for _, gv := range list {
		g, err := asObj(gv)
		if err != nil {
			return nil, err
		}
		mask, err := asList(g["target_mask"])
		if err != nil {
			return nil, err
		}
		targets := 0
		for _, t := range mask {
			if truthy(t) {
				targets++
			}
		}
		id, err := mustKey(g, "window_id")
		if err != nil {
			return nil, err
		}
		start, err := mustKey(g, "window_start_ms")
		if err != nil {
			return nil, err
		}
		end, err := mustKey(g, "window_end_ms")
		if err != nil {
			return nil, err
		}
		nodeIDs, err := asList(g["node_ids"])
		if err != nil {
			return nil, err
		}
		edges, err := asList(g["edges"])
		if err != nil {
			return nil, err
		}
		windows = append(windows, obj{
			"window_id":       id,
			"window_start_ms": start,
			"window_end_ms":   end,
			"nodes":           len(nodeIDs),
			"edges":           len(edges),
			"targets":         targets,
		})
	}
	quality, err := d.quality(path)
	if err != nil {
		return nil, err
	}
	return obj{
		"capture_id":    captureID,
		"directory":     filepath.Base(path),
		"window_ms":     graphs["window_ms"],
		"feature_names": getOr(graphs, "feature_names", []any{}),
		"quality":       quality,
		"windows":       windows,
	}, nil
}

func mustKey(m obj, key string) (any, error) {
	v, ok := m[key]
	if !ok {
		return nil, fmt.Errorf("missing key %q", key)
	}
	return v, nil
}

func (d *DashboardData) Window(captureID, windowID string) (obj, error) {
	path, err := d.captureDir(captureID)
	if err != nil {
		return nil, err
	}
	graphs, err := d.graphs(path)
	if err != nil {
		return nil, err
	}
	list, err := graphList(graphs)
	if err != nil {
		return nil, err
	}
	for _, gv := range list {
		g, err := asObj(gv)
		if err != nil {
			return nil, err
		}
		if !strEquals(g["window_id"], windowID) {
			continue
		}
		return windowDetail(graphs, g, captureID, windowID)
	}
	return nil, apiErrorf(http.StatusNotFound, "Unknown window %s for capture %s", windowID, captureID)
}

// windowDetail renders one graph. Index/type assertions on malformed rows can
// still panic; callAPI's last-resort recover turns those into a 500.
func windowDetail(graphs, g obj, captureID, windowID string) (obj, error) {
	namesAny := getOr(graphs, "feature_names", []any{})
	names, err := asList(namesAny)
	if err != nil {
		return nil, err
	}
	var lists [4][]any
	for i, k := range []string{"target_mask", "x", "evidence_refs", "node_ids"} {
		if lists[i], err = asList(g[k]); err != nil {
			return nil, err
		}
	}
	targetMask, x, refs, nodeIDs := lists[0], lists[1], lists[2], lists[3]
	nodes := []any{}
	for i, id := range nodeIDs {
		row, err := asList(x[i])
		if err != nil {
			return nil, err
		}
		features := obj{}
		for k := 0; k < len(names) && k < len(row); k++ {
			features[names[k].(string)] = row[k]
		}
		nodes = append(nodes, obj{
			"id":            id,
			"index":         i,
			"is_target":     truthy(targetMask[i]),
			"features":      features,
			"evidence_refs": refs[i],
		})
	}
	rawEdges, err := asList(g["edges"])
	if err != nil {
		return nil, err
	}
	// edge_ip_bytes, status and rejected_packets are optional (absent in older extracts).
	var edgeBytes []any
	if raw, ok := g["edge_ip_bytes"]; ok {
		if edgeBytes, err = asList(raw); err != nil {
			return nil, err
		}
	}
	edges := []any{}
	for i, ev := range rawEdges {
		e, err := asList(ev)
		if err != nil {
			return nil, err
		}
		edge := obj{"src": e[0], "dst": e[1]}
		if i < len(edgeBytes) {
			edge["ip_bytes"] = edgeBytes[i]
		}
		edges = append(edges, edge)
	}
	start, err := mustKey(g, "window_start_ms")
	if err != nil {
		return nil, err
	}
	end, err := mustKey(g, "window_end_ms")
	if err != nil {
		return nil, err
	}
	detail := obj{
		"capture_id":      captureID,
		"window_id":       windowID,
		"window_start_ms": start,
		"window_end_ms":   end,
		"feature_names":   namesAny,
		"nodes":           nodes,
		"edges":           edges,
	}
	for _, k := range []string{"status", "rejected_packets"} {
		if v, ok := g[k]; ok {
			detail[k] = v
		}
	}
	return detail, nil
}

func loadFlowIndex(p string) (any, error) {
	rows, err := loadNDJSON(p)
	if err != nil {
		return nil, err
	}
	list, err := asList(rows)
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	for _, row := range list {
		r, err := asObj(row)
		if err != nil {
			return nil, err
		}
		fid, err := mustKey(r, "flow_id")
		if err != nil {
			return nil, err
		}
		id, ok := fid.(string)
		if !ok {
			continue // a non-string id can never match a query id
		}
		m[id] = row
	}
	return m, nil
}

func (d *DashboardData) Flows(captureID string, p params) (obj, error) {
	ids := []string{}
	for _, s := range strings.Split(p["ids"], ",") {
		if s = strings.TrimSpace(s); s != "" {
			ids = append(ids, s)
		}
	}
	if len(ids) == 0 {
		return nil, apiErrorf(http.StatusBadRequest, "ids query parameter is required")
	}
	if len(ids) > maxFlowIDs {
		return nil, apiErrorf(http.StatusBadRequest, "At most %d ids", maxFlowIDs)
	}
	dir, err := d.captureDir(captureID)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "flows.ndjson")
	if !isFile(path) {
		return obj{"capture_id": captureID, "flows": []any{}, "missing": ids}, nil
	}
	idx, err := d.cached(path, loadFlowIndex)
	if err != nil {
		return nil, err
	}
	byID := idx.(map[string]any)
	found, missing := []any{}, []string{}
	for _, id := range ids {
		if row, ok := byID[id]; ok {
			found = append(found, row)
		} else {
			missing = append(missing, id)
		}
	}
	return obj{"capture_id": captureID, "flows": found, "missing": missing}, nil
}
