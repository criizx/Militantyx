package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var loopbackHosts = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}

const missingSPAHTML = `<!doctype html><meta charset="utf-8"><title>militantyx dashboard</title>
<body style="font-family:sans-serif;padding:2rem">
<h1>Dashboard frontend is not built</h1>
<p>Run <code>npm ci &amp;&amp; npm run build</code> in <code>sources/dashboard</code>,
or pass <code>--static</code>. The JSON API is available under <code>/api/</code>.</p>
</body>
`

// staticCandidates are the default SPA locations, relative to the working directory.
var staticCandidates = []string{"../dist", "sources/dashboard/dist", "dist"}

// defaultStaticDir returns the first candidate directory containing index.html,
// or "" when none exists (the server then serves the "frontend is not built" page).
func defaultStaticDir() string {
	for _, c := range staticCandidates {
		if isFile(filepath.Join(c, "index.html")) {
			return c
		}
	}
	return ""
}

// Server is the read-only dashboard HTTP handler.
type Server struct {
	data                *DashboardData
	staticRoot          string // resolved; "" when unset
	enforceLoopbackHost bool
	quiet               bool
}

func NewServer(data *DashboardData, staticRoot string, enforceLoopbackHost, quiet bool) *Server {
	s := &Server{data: data, enforceLoopbackHost: enforceLoopbackHost, quiet: quiet}
	if staticRoot != "" {
		s.staticRoot = resolvePath(staticRoot)
	}
	return s
}

func (s *Server) send(w http.ResponseWriter, r *http.Request, status int, body []byte, contentType, cache string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", fmt.Sprint(len(body)))
	h.Set("Cache-Control", cache)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	if !s.quiet {
		fmt.Fprintf(os.Stderr, "%s - - \"%s %s\" %d -\n", r.RemoteAddr, r.Method, r.RequestURI, status)
	}
}

// sendJSON encodes payload with NaN/Inf rejected (HTTP 500 instead).
func (s *Server) sendJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		status = http.StatusInternalServerError
		buf.Reset()
		_ = enc.Encode(obj{"error": "Failed to encode response: " + err.Error()})
	}
	s.send(w, r, status, bytes.TrimRight(buf.Bytes(), "\n"), "application/json; charset=utf-8", "no-store")
}

func (s *Server) hostAllowed(r *http.Request) bool {
	if !s.enforceLoopbackHost {
		return true
	}
	host := strings.TrimSpace(r.Host)
	var hostname string
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end >= 0 {
			hostname = host[1:end]
		} else {
			hostname = host
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		hostname = host[:i]
	} else {
		hostname = host
	}
	return loopbackHosts[strings.ToLower(hostname)]
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		s.sendJSON(w, r, http.StatusMethodNotAllowed, obj{"error": "Read-only server"})
		return
	default:
		s.sendJSON(w, r, http.StatusNotImplemented, obj{"error": "Unsupported method"})
		return
	}
	if !s.hostAllowed(r) {
		s.sendJSON(w, r, http.StatusForbidden, obj{"error": "Host not allowed"})
		return
	}
	rawPath, rawQuery := splitRequestURI(r)
	if rawPath == "/api" || strings.HasPrefix(rawPath, "/api/") {
		payload, status := s.callAPI(rawPath, parseQuery(rawQuery))
		s.sendJSON(w, r, status, payload)
		return
	}
	s.serveStatic(w, r, rawPath)
}

func splitRequestURI(r *http.Request) (string, string) {
	raw := r.RequestURI
	if !strings.HasPrefix(raw, "/") {
		return r.URL.EscapedPath(), r.URL.RawQuery
	}
	if i := strings.Index(raw, "#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.Index(raw, "?"); i >= 0 {
		return raw[:i], raw[i+1:]
	}
	return raw, ""
}

func unquote(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// parseQuery mirrors urllib.parse.parse_qs (blank values dropped) followed by
// taking the last value of every key.
func parseQuery(q string) params {
	out := params{}
	for _, pair := range strings.Split(q, "&") {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || value == "" {
			continue
		}
		n, err1 := url.QueryUnescape(name)
		v, err2 := url.QueryUnescape(value)
		if err1 != nil {
			n = name
		}
		if err2 != nil {
			v = value
		}
		out[n] = v
	}
	return out
}

// callAPI routes an API request and maps returned errors to error payloads:
// *apiError keeps its own status and message, anything else is a 500.
func (s *Server) callAPI(rawPath string, p params) (payload any, status int) {
	// Last-resort safety net only: unchecked type assertions or indexing on
	// malformed JSON rows may still panic. No code path relies on this
	// intentionally; expected failures are returned as errors.
	defer func() {
		if rec := recover(); rec != nil {
			payload = obj{"error": fmt.Sprintf("Failed to read data: %v", rec)}
			status = http.StatusInternalServerError
		}
	}()
	result, err := s.route(rawPath, p)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			return obj{"error": ae.msg}, ae.status
		}
		return obj{"error": fmt.Sprintf("Failed to read data: %v", err)}, http.StatusInternalServerError
	}
	return result, http.StatusOK
}

func (s *Server) route(rawPath string, p params) (obj, error) {
	var seg []string
	for _, part := range strings.Split(rawPath, "/") {
		if part != "" {
			seg = append(seg, unquote(part))
		}
	}
	seg = seg[1:] // leading "api"
	d := s.data
	n := len(seg)
	switch {
	case n == 1 && seg[0] == "health":
		return d.Meta()
	case n == 1 && seg[0] == "comparison":
		return d.Comparison()
	case n == 1 && seg[0] == "runs":
		return d.ListRuns()
	case n == 2 && seg[0] == "runs":
		return d.RunMetrics(seg[1])
	case n == 3 && seg[0] == "runs" && seg[2] == "pr":
		return d.PRCurve(seg[1])
	case n == 3 && seg[0] == "runs" && seg[2] == "histogram":
		return d.Histogram(seg[1], p)
	case n == 3 && seg[0] == "runs" && seg[2] == "observations":
		return d.Observations(seg[1], p)
	case n == 1 && seg[0] == "captures":
		return d.ListCaptures()
	case n == 2 && seg[0] == "captures":
		return d.Capture(seg[1])
	case n == 4 && seg[0] == "captures" && seg[2] == "windows":
		return d.Window(seg[1], seg[3])
	case n == 3 && seg[0] == "captures" && seg[2] == "flows":
		return d.Flows(seg[1], p)
	}
	return nil, apiErrorf(http.StatusNotFound, "Unknown API route: %s", rawPath)
}

var mimeTypes = map[string]string{
	".html": "text/html", ".htm": "text/html", ".js": "text/javascript", ".mjs": "text/javascript",
	".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png",
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".ico": "image/x-icon",
	".webp": "image/webp", ".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf",
	".otf": "font/otf", ".txt": "text/plain", ".csv": "text/csv", ".xml": "application/xml",
	".webmanifest": "application/manifest+json", ".wasm": "application/wasm",
}

func contentTypeFor(name string) string {
	ct := mimeTypes[strings.ToLower(filepath.Ext(name))]
	if ct == "" {
		return "application/octet-stream"
	}
	if strings.HasPrefix(ct, "text/") || ct == "application/javascript" || ct == "application/json" {
		ct += "; charset=utf-8"
	}
	return ct
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request, urlPath string) {
	if s.staticRoot == "" || !isFile(filepath.Join(s.staticRoot, "index.html")) {
		s.send(w, r, http.StatusServiceUnavailable, []byte(missingSPAHTML), "text/html; charset=utf-8", "no-store")
		return
	}
	rel := strings.TrimLeft(unquote(urlPath), "/")
	if rel == "" {
		rel = "index.html"
	}
	candidate := filepath.Clean(filepath.Join(s.staticRoot, filepath.FromSlash(rel)))
	if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
		candidate = resolved
	}
	if !within(s.staticRoot, candidate) {
		s.sendJSON(w, r, http.StatusNotFound, obj{"error": "Not found"})
		return
	}
	if !isFile(candidate) {
		if strings.Contains(path.Base(strings.TrimRight(rel, "/")), ".") {
			s.sendJSON(w, r, http.StatusNotFound, obj{"error": "Not found"})
			return
		}
		candidate = filepath.Join(s.staticRoot, "index.html")
	}
	body, err := os.ReadFile(candidate)
	if err != nil {
		s.sendJSON(w, r, http.StatusInternalServerError, obj{"error": "Failed to read data: " + err.Error()})
		return
	}
	cache := "no-cache"
	if filepath.Base(filepath.Dir(candidate)) == "assets" {
		cache = "public, max-age=31536000, immutable"
	}
	s.send(w, r, http.StatusOK, body, contentTypeFor(candidate), cache)
}
