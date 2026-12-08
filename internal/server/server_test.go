package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

type fakePinger struct{ err error }

func (f fakePinger) Ping(context.Context) error { return f.err }

func get(h http.Handler, p string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
	return rec
}

func TestLoadConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if _, err := LoadConfig(env(nil)); err == nil {
		t.Error("expected error without database url")
	}
	c, err := LoadConfig(env(map[string]string{"GATELO_DATABASE_URL": "postgres://x"}))
	if err != nil || c.Listen != ":8080" || c.DatabaseURL != "postgres://x" {
		t.Errorf("got %+v, %v", c, err)
	}
	c, _ = LoadConfig(env(map[string]string{"GATELO_DATABASE_URL": "x", "GATELO_LISTEN": ":9"}))
	if c.Listen != ":9" {
		t.Errorf("listen=%s", c.Listen)
	}
}

func TestHealthReadyVersion(t *testing.T) {
	h := NewHandler(fakePinger{}, nil)
	if r := get(h, "/healthz"); r.Code != 200 {
		t.Errorf("healthz %d", r.Code)
	}
	if r := get(h, "/readyz"); r.Code != 200 {
		t.Errorf("readyz %d", r.Code)
	}
	r := get(h, "/api/v1/version")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"version"`) {
		t.Errorf("version %d %s", r.Code, r.Body)
	}
	down := NewHandler(fakePinger{errors.New("down")}, nil)
	if r := get(down, "/readyz"); r.Code != 503 {
		t.Errorf("readyz down %d", r.Code)
	}
	if r := get(down, "/healthz"); r.Code != 200 {
		t.Errorf("healthz must not depend on db: %d", r.Code)
	}
	if r := get(h, "/api/v1/nope"); r.Code != 404 {
		t.Errorf("unknown api %d", r.Code)
	}
}

func TestUI(t *testing.T) {
	// no index.html: placeholder
	h := NewHandler(fakePinger{}, fstest.MapFS{})
	if r := get(h, "/anything"); r.Code != 200 || !strings.Contains(r.Body.String(), "Gatelo") {
		t.Errorf("placeholder %d", r.Code)
	}
	ui := fstest.MapFS{
		"index.html":    {Data: []byte("<html>INDEX</html>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
	h = NewHandler(fakePinger{}, ui)
	if r := get(h, "/"); !strings.Contains(r.Body.String(), "INDEX") {
		t.Errorf("root: %s", r.Body)
	}
	if r := get(h, "/assets/app.js"); !strings.Contains(r.Body.String(), "console.log") {
		t.Errorf("asset: %s", r.Body)
	}
	if r := get(h, "/projects/42"); r.Code != 200 || !strings.Contains(r.Body.String(), "INDEX") {
		t.Errorf("spa fallback %d %s", r.Code, r.Body)
	}
}

func do(h http.Handler, method, p string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, p, nil))
	return rec
}

func testUI() fstest.MapFS {
	return fstest.MapFS{
		"index.html":      {Data: []byte("<html>INDEX</html>")},
		"assets/app.js":   {Data: []byte("console.log(1)")},
		"favicon.svg":     {Data: []byte("<svg/>")},
		"assets/sub/x.js": {Data: []byte("x")},
	}
}

func jsonError(t *testing.T, r *httptest.ResponseRecorder) string {
	t.Helper()
	if ct := r.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content-type %q, want JSON (body %q)", ct, r.Body)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil || body.Error == "" {
		t.Errorf("body %q is not {\"error\": ...}: %v", r.Body, err)
	}
	return body.Error
}

func TestSPAFallbackRules(t *testing.T) {
	h := NewHandler(fakePinger{}, testUI())
	cases := []struct {
		method, path string
		code         int
		bodyHas      string
	}{
		{"GET", "/", 200, "INDEX"},
		{"HEAD", "/", 200, ""},
		{"GET", "/index.html", 200, "INDEX"},
		{"GET", "/projects/42", 200, "INDEX"},
		{"GET", "/assets", 200, "INDEX"}, // directory, no extension
		{"GET", "/assets/app.js", 200, "console.log"},
		{"GET", "/favicon.svg", 200, "<svg/>"},
		{"GET", "/missing.js", 404, ""},
		{"GET", "/assets/missing.css", 404, ""},
		{"GET", "/assets/nothing", 404, ""},
		{"GET", "/deep/path/missing.png", 404, ""},
	}
	for _, c := range cases {
		r := do(h, c.method, c.path)
		if r.Code != c.code {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, r.Code, c.code)
		}
		if c.bodyHas != "" && !strings.Contains(r.Body.String(), c.bodyHas) {
			t.Errorf("%s %s body %q lacks %q", c.method, c.path, r.Body, c.bodyHas)
		}
		if r.Code == 404 && strings.Contains(r.Body.String(), "INDEX") {
			t.Errorf("%s %s served index.html for a missing file", c.method, c.path)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		for _, p := range []string{"/", "/projects/1", "/assets/app.js", "/missing.js"} {
			r := do(h, m, p)
			if r.Code != 405 || r.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s = %d Allow=%q, want 405 with Allow: GET, HEAD", m, p, r.Code, r.Header().Get("Allow"))
			}
		}
	}
	// The placeholder (no UI) obeys the same method rule.
	if r := do(NewHandler(fakePinger{}, nil), "POST", "/"); r.Code != 405 {
		t.Errorf("placeholder POST = %d", r.Code)
	}
}

func TestCacheControl(t *testing.T) {
	h := NewHandler(fakePinger{}, testUI())
	want := map[string]string{
		"/":               "no-cache",
		"/index.html":     "no-cache",
		"/projects/1":     "no-cache",
		"/assets/app.js":  "public, max-age=31536000, immutable",
		"/api/v1/version": "no-store",
		"/healthz":        "no-store",
		"/readyz":         "no-store",
		"/api/nope":       "no-store",
	}
	for p, cc := range want {
		if got := do(h, "GET", p).Header().Get("Cache-Control"); got != cc {
			t.Errorf("%s Cache-Control=%q, want %q", p, got, cc)
		}
	}
	if got := do(h, "GET", "/assets/missing.js").Header().Get("Cache-Control"); strings.Contains(got, "immutable") {
		t.Errorf("a 404 under /assets must not be cached immutably: %q", got)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := NewHandler(fakePinger{}, testUI())
	for _, c := range [][2]string{
		{"GET", "/"}, {"GET", "/assets/app.js"}, {"GET", "/missing.js"}, {"POST", "/"},
		{"GET", "/healthz"}, {"GET", "/readyz"}, {"GET", "/api/v1/version"}, {"GET", "/api/nope"}, {"POST", "/api/v1/version"},
	} {
		r := do(h, c[0], c[1])
		hd := r.Header()
		if hd.Get("X-Content-Type-Options") != "nosniff" || hd.Get("X-Frame-Options") != "DENY" || hd.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s %s: missing basic security headers: %v", c[0], c[1], hd)
		}
		csp := hd.Get("Content-Security-Policy")
		for _, d := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'self'"} {
			if !strings.Contains(csp, d) {
				t.Errorf("%s %s: CSP %q lacks %q", c[0], c[1], csp, d)
			}
		}
		if strings.Contains(csp, "unsafe-inline") && strings.Contains(csp, "script-src") && strings.Contains(strings.SplitN(csp, "script-src", 2)[1], "unsafe-inline") {
			t.Errorf("CSP allows inline scripts: %q", csp)
		}
	}
}

func TestAPIErrorsAreJSON(t *testing.T) {
	h := NewHandler(fakePinger{}, testUI()) // a UI is mounted: /api must still not fall back to it
	for _, p := range []string{"/api", "/api/", "/api/nope", "/api/v1/nope", "/api/v1/version/extra", "/api/v2/version"} {
		r := do(h, "GET", p)
		if r.Code != 404 {
			t.Errorf("GET %s = %d, want 404", p, r.Code)
		}
		jsonError(t, r)
		if strings.Contains(r.Body.String(), "INDEX") {
			t.Errorf("GET %s returned index.html", p)
		}
	}
	// Unknown API paths 404 for any method.
	if r := do(h, "POST", "/api/nope"); r.Code != 404 {
		t.Errorf("POST /api/nope = %d", r.Code)
	}
}

func TestWrongMethodOnKnownRoute(t *testing.T) {
	h := NewHandler(fakePinger{}, testUI())
	for _, p := range []string{"/healthz", "/readyz", "/api/v1/version"} {
		for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
			r := do(h, m, p)
			if r.Code != 405 {
				t.Errorf("%s %s = %d, want 405", m, p, r.Code)
				continue
			}
			if r.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s Allow=%q", m, p, r.Header().Get("Allow"))
			}
			jsonError(t, r)
		}
		if r := do(h, "HEAD", p); r.Code != 200 {
			t.Errorf("HEAD %s = %d, want 200", p, r.Code)
		}
	}
}

func TestReadyzDraining(t *testing.T) {
	s := New(fakePinger{}, testUI())
	if r := do(s, "GET", "/readyz"); r.Code != 200 {
		t.Fatalf("readyz before drain %d", r.Code)
	}
	s.BeginDrain()
	r := do(s, "GET", "/readyz")
	if r.Code != 503 || !strings.Contains(r.Body.String(), "draining") {
		t.Errorf("readyz while draining = %d %s", r.Code, r.Body)
	}
	if r := do(s, "GET", "/healthz"); r.Code != 200 {
		t.Errorf("healthz must stay 200 while draining: %d", r.Code)
	}
	if r := do(s, "GET", "/api/v1/version"); r.Code != 200 {
		t.Errorf("in-flight API must keep working while draining: %d", r.Code)
	}
}
