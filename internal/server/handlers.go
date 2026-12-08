package server

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"gatelo/internal/version"
)

// Pinger reports whether the database is reachable.
type Pinger interface {
	Ping(ctx context.Context) error
}

const placeholderPage = `<!doctype html><html><head><meta charset="utf-8"><title>Gatelo</title></head>` +
	`<body><h1>Gatelo</h1><p>The web UI has not been built into this binary.</p></body></html>`

// contentSecurityPolicy suits the Vite-built SPA: one external module script, no
// inline scripts, same-origin API calls. style-src has no 'unsafe-inline': React
// applies style props through the CSSOM, which CSP does not block.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; " +
	"base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

const (
	cacheIndex     = "no-cache"
	cacheAssets    = "public, max-age=31536000, immutable"
	cacheNoStore   = "no-store"
	allowReadOnly  = "GET, HEAD"
	assetsPrefix   = "/assets/"
	readyzDeadline = 2 * time.Second
)

// Server is the HTTP handler. Call BeginDrain on shutdown so readiness fails
// before connections are drained.
type Server struct {
	db       Pinger
	ui       http.Handler
	uiFS     fs.FS // nil when the placeholder is served
	draining atomic.Bool
	routes   map[string]http.HandlerFunc // exact-path, GET/HEAD only
}

// New builds the server. ui may be nil.
func New(db Pinger, ui fs.FS) *Server {
	s := &Server{db: db}
	if ui != nil {
		if _, err := fs.Stat(ui, "index.html"); err == nil {
			s.uiFS = ui
			s.ui = http.FileServerFS(ui)
		}
	}
	s.routes = map[string]http.HandlerFunc{
		"/healthz": func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		},
		"/readyz":         s.readyz,
		"/api/v1/version": func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, version.Get()) },
	}
	return s
}

// NewHandler builds the HTTP handler. ui may be nil.
func NewHandler(db Pinger, ui fs.FS) http.Handler { return New(db, ui) }

// BeginDrain makes /readyz return 503 so load balancers stop sending traffic.
func (s *Server) BeginDrain() { s.draining.Store(true) }

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "draining"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), readyzDeadline)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", contentSecurityPolicy)

	p := path.Clean("/" + r.URL.Path)
	if route, ok := s.routes[p]; ok {
		if !readOnly(r.Method) {
			methodNotAllowedJSON(w)
			return
		}
		route(w, r)
		return
	}
	if p == "/api" || strings.HasPrefix(p, "/api/") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if !readOnly(r.Method) {
		h.Set("Allow", allowReadOnly)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.serveUI(w, r, p)
}

func readOnly(method string) bool { return method == http.MethodGet || method == http.MethodHead }

func (s *Server) serveUI(w http.ResponseWriter, r *http.Request, p string) {
	if s.uiFS == nil {
		w.Header().Set("Cache-Control", cacheIndex)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(placeholderPage))
		return
	}
	name := strings.TrimPrefix(p, "/")
	if name != "" && name != "index.html" {
		if st, err := fs.Stat(s.uiFS, name); err == nil && !st.IsDir() {
			if strings.HasPrefix(p, assetsPrefix) {
				w.Header().Set("Cache-Control", cacheAssets)
			} else {
				w.Header().Set("Cache-Control", cacheIndex)
			}
			s.ui.ServeHTTP(w, r)
			return
		}
		// A missing file is a 404, never the SPA shell: that would hand HTML to a
		// browser asking for a script or image.
		if path.Ext(p) != "" || strings.HasPrefix(p, assetsPrefix) {
			http.NotFound(w, r)
			return
		}
	}
	b, err := fs.ReadFile(s.uiFS, "index.html")
	if err != nil {
		http.Error(w, "index.html unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", cacheIndex)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", cacheNoStore)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func methodNotAllowedJSON(w http.ResponseWriter) {
	w.Header().Set("Allow", allowReadOnly)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}
