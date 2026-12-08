package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	k1  = "1111111111111111111111111111111111111111111111111111111111111111"
	k2  = "2222222222222222222222222222222222222222222222222222222222222222"
	k3  = "3333333333333333333333333333333333333333333333333333333333333333"
	tok = "ghp_SECRETTOKEN123"
)

func marker(k string) string { return "text\n<!-- gatelo-key:" + k + " -->" }

func newB(t *testing.T, h http.Handler) *Backend {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	b, err := New(Config{APIURL: srv.URL, Owner: "o", Repo: "r", Token: tok, Labels: []string{"gatelo", "x"}, Transport: srv.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewValidation(t *testing.T) {
	for _, c := range []Config{{Owner: "a/b", Repo: "r"}, {Owner: "o", Repo: ""}, {Owner: "o", Repo: ".."}, {Owner: "o", Repo: "r", APIURL: "ftp://x"}} {
		if _, err := New(c); err == nil {
			t.Errorf("expected error for %+v", c)
		}
	}
	if _, err := New(Config{Owner: "o", Repo: "r"}); err != nil {
		t.Fatal(err)
	}
}

func TestListPaginationAndFiltering(t *testing.T) {
	var srvURL string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" || r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Errorf("bad headers: %v", r.Header)
		}
		if r.URL.Path != "/repos/o/r/issues" {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.URL.Query().Get("page") == "2" {
			fmt.Fprintf(w, `[{"number":3,"state":"open","body":%q,"created_at":"2026-01-02T00:00:00Z","user":{"login":"github-actions[bot]"}},
{"number":4,"state":"open","body":"no marker","user":{"login":"github-actions[bot]"}}]`, marker(k3))
			return
		}
		q := r.URL.Query()
		if q.Get("labels") != "gatelo" || q.Get("state") != "all" || q.Get("per_page") != "100" {
			t.Errorf("query %v", q)
		}
		w.Header().Set("Link", fmt.Sprintf(`<%s/repos/o/r/issues?page=2>; rel="next", <%s/x>; rel="last"`, srvURL, srvURL))
		fmt.Fprintf(w, `[{"number":1,"state":"closed","body":%q,"created_at":"2026-01-01T00:00:00Z","user":{"login":"github-actions[bot]"}},
{"number":2,"state":"open","body":%q,"created_at":"2026-01-01T00:00:00Z","user":{"login":"mallory"}},
{"number":5,"state":"open","body":%q,"pull_request":{"url":"u"},"user":{"login":"github-actions[bot]"}}]`, marker(k1), marker(k2), marker("4444444444444444444444444444444444444444444444444444444444444444"))
	})
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	srvURL = srv.URL
	b, err := New(Config{APIURL: srv.URL, Owner: "o", Repo: "r", Token: tok, Labels: []string{"gatelo"}, Transport: srv.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	items, err := b.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("got %d items: %+v", len(items), items)
	}
	want := []struct {
		id, key, state string
		bot            bool
	}{{"1", k1, "closed", true}, {"2", k2, "open", false}, {"3", k3, "open", true}}
	for i, w := range want {
		g := items[i]
		if g.ID != w.id || g.Key != w.key || g.State != w.state || g.CreatedByBot != w.bot || g.Created.IsZero() {
			t.Errorf("item %d: %+v", i, g)
		}
	}
}

func TestListOffHostNextLinkRejected(t *testing.T) {
	b := newB(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://evil.example/issues>; rel="next"`)
		fmt.Fprint(w, `[]`)
	}))
	_, err := b.List(context.Background())
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("err = %v", err)
	}
}

func TestAuthErrorsHideToken(t *testing.T) {
	for _, code := range []int{401, 403} {
		b := newB(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			io.WriteString(w, "bad credentials "+tok)
		}))
		_, err := b.List(context.Background())
		if err == nil || strings.Contains(err.Error(), tok) || !strings.Contains(err.Error(), fmt.Sprint(code)) {
			t.Errorf("%d: err = %v", code, err)
		}
	}
}

func TestRateLimitRetry(t *testing.T) {
	var n int32
	b := newB(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			return
		}
		fmt.Fprint(w, `[]`)
	}))
	if _, err := b.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("requests = %d", n)
	}
}

func TestWrites(t *testing.T) {
	type rec struct {
		method, path string
		body         map[string]any
	}
	var got []rec
	b := newB(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		m := map[string]any{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Error(err)
		}
		got = append(got, rec{r.Method, r.URL.Path, m})
		w.WriteHeader(201)
		io.WriteString(w, `{"number":42}`)
	}))
	ctx := context.Background()
	id, err := b.Create(ctx, k1, "T", "B")
	if err != nil || id != "42" {
		t.Fatalf("create: %q %v", id, err)
	}
	if err := b.Update(ctx, "42", "T2", "B2"); err != nil {
		t.Fatal(err)
	}
	if err := b.Reopen(ctx, "42", "T3", "B3"); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(ctx, "../x", "t", "b"); err == nil {
		t.Error("expected invalid id error")
	}
	if len(got) != 3 {
		t.Fatalf("requests: %d", len(got))
	}
	c := got[0]
	labels, _ := c.body["labels"].([]any)
	if c.method != "POST" || c.path != "/repos/o/r/issues" || c.body["title"] != "T" || c.body["body"] != "B" || len(labels) != 2 {
		t.Errorf("create: %+v", c)
	}
	u := got[1]
	if u.method != "PATCH" || u.path != "/repos/o/r/issues/42" || u.body["title"] != "T2" || u.body["body"] != "B2" || len(u.body) != 2 {
		t.Errorf("update: %+v", u)
	}
	r := got[2]
	if r.method != "PATCH" || r.body["state"] != "open" || r.body["title"] != "T3" || r.body["body"] != "B3" {
		t.Errorf("reopen: %+v", r)
	}
}

func TestListParsesEngineMarker(t *testing.T) {
	b := newB(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[{"number":1,"state":"open","body":%q,"user":{"login":"github-actions[bot]"}},
{"number":2,"state":"open","body":%q,"user":{"login":"github-actions[bot]"}},
{"number":3,"state":"open","body":%q,"user":{"login":"github-actions[bot]"}}]`,
			marker(k1)+"\n<!-- gatelo-engine:semgrep -->", marker(k2), marker(k3)+"\n<!-- gatelo-engine:A B -->")
	}))
	items, err := b.List(context.Background())
	if err != nil || len(items) != 3 {
		t.Fatal(items, err)
	}
	if items[0].EngineID != "semgrep" || items[1].EngineID != "" || items[2].EngineID != "" {
		t.Errorf("engines: %+v", items)
	}
}

func TestClose(t *testing.T) {
	var method, path string
	var body map[string]any
	status := 200
	b := newB(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		method, path = r.Method, r.URL.Path
		body = map[string]any{}
		json.Unmarshal(raw, &body)
		w.WriteHeader(status)
		io.WriteString(w, `{"message":"x"}`)
	}))
	ctx := context.Background()
	if err := b.Close(ctx, "42", "", "closed body"); err != nil {
		t.Fatal(err)
	}
	if method != "PATCH" || path != "/repos/o/r/issues/42" || body["state"] != "closed" ||
		body["state_reason"] != "completed" || body["body"] != "closed body" {
		t.Errorf("%s %s %v", method, path, body)
	}
	if _, has := body["title"]; has {
		t.Errorf("empty title must be omitted: %v", body)
	}
	if err := b.Close(ctx, "42", "T", "b"); err != nil || body["title"] != "T" {
		t.Errorf("title: %v %v", body, err)
	}
	if err := b.Close(ctx, "../x", "t", "b"); err == nil {
		t.Error("expected invalid id error")
	}
	status = 500
	err := b.Close(ctx, "42", "", "b")
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Errorf("server error: %v", err)
	}
	status = 404
	if err := b.Close(ctx, "42", "", "b"); err == nil {
		t.Error("expected 404 error")
	}
}
