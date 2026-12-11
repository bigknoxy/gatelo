package github

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatelo/internal/decorate"
	"gatelo/internal/scanner/gateresult"
	"gatelo/internal/scanner/model"
	"gatelo/internal/tracker"
)

const (
	token = "ghs_test-token-value"
	sha   = "0123456789012345678901234567890123456789"
)

type request struct {
	Method, Path string
	Body         struct {
		Name       string `json:"name"`
		HeadSHA    string `json:"head_sha"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
		Output     *struct {
			Title       string       `json:"title"`
			Summary     string       `json:"summary"`
			Annotations []annotation `json:"annotations"`
		} `json:"output"`
	}
}

// server records requests; respond may answer instead of the default.
func server(t *testing.T, respond func(n int, w http.ResponseWriter) bool) (Env, Doer, *[]request) {
	t.Helper()
	var got []request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := request{Method: r.Method, Path: r.URL.Path}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &req.Body); err != nil {
			t.Errorf("body: %v", err)
		}
		if h := r.Header.Get("Authorization"); h != "Bearer "+token {
			t.Errorf("authorization = %q", h)
		}
		got = append(got, req)
		if respond != nil && respond(len(got), w) {
			return
		}
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = w.Write([]byte(`{"id":42}`))
	}))
	t.Cleanup(srv.Close)
	client, err := tracker.NewClient(tracker.Config{
		AllowedHosts:      []string{strings.TrimPrefix(srv.URL, "http://")},
		AuthScheme:        "Bearer",
		Token:             token,
		AllowInsecureHTTP: true,
		Sleep:             func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return Env{APIURL: srv.URL, Repo: "o/r", SHA: sha, Token: token}, client, &got
}

func report(status string, findings ...model.Finding) *decorate.Report {
	r := &decorate.Report{
		Gate:     gateresult.Result{Schema: gateresult.Schema, Status: status},
		Findings: findings,
		Counts:   map[model.Severity]int{},
	}
	for _, f := range findings {
		r.Counts[f.Severity]++
	}
	return r
}

func finding(engine, path string, line int, sev model.Severity) model.Finding {
	return model.Finding{EngineID: engine, EngineRuleID: "R1", Message: "bad thing",
		Location: model.Location{Path: path, StartLine: line}, Severity: sev}
}

func TestDecorateSequence(t *testing.T) {
	env, doer, got := server(t, nil)
	whole := finding("ruff", "b.py", 0, model.SeverityMinor)
	major := finding("ruff", "a.py", 7, model.SeverityMajor)
	major.Location.EndLine = 9
	major.Message = "two\nlines\u202e"
	if err := Decorate(context.Background(), doer, env, report("failed", whole, major), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	rs := *got
	if len(rs) != 3 {
		t.Fatalf("%d requests", len(rs))
	}
	if r := rs[0]; r.Method != "POST" || r.Path != "/repos/o/r/check-runs" || r.Body.Name != "gatelo/gate" ||
		r.Body.HeadSHA != sha || r.Body.Status != "in_progress" || r.Body.Conclusion != "" {
		t.Errorf("create = %+v", r)
	}
	if r := rs[1]; r.Method != "PATCH" || r.Path != "/repos/o/r/check-runs/42" || r.Body.Output == nil ||
		r.Body.Output.Title != "Quality gate failed" || !strings.Contains(r.Body.Output.Summary, "quality gate: failed") {
		t.Fatalf("update = %+v", r)
	}
	want := []annotation{
		{Path: "a.py", StartLine: 7, EndLine: 9, Level: "warning", Message: "two lines", Title: "ruff R1"},
		{Path: "b.py", StartLine: 1, EndLine: 1, Level: "notice", Message: "bad thing", Title: "ruff R1"},
	}
	if a := rs[1].Body.Output.Annotations; len(a) != 2 || a[0] != want[0] || a[1] != want[1] {
		t.Errorf("annotations = %+v", a)
	}
	if r := rs[2]; r.Method != "PATCH" || r.Body.Status != "completed" || r.Body.Conclusion != "failure" {
		t.Errorf("complete = %+v", r)
	}
}

func TestDecoratePassedWithoutFindings(t *testing.T) {
	env, doer, got := server(t, nil)
	if err := Decorate(context.Background(), doer, env, report("passed"), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	if rs := *got; len(rs) != 3 || len(rs[1].Body.Output.Annotations) != 0 || rs[2].Body.Conclusion != "success" {
		t.Errorf("requests = %+v", rs)
	}
}

func many(n int) []model.Finding {
	fs := make([]model.Finding, n)
	for i := range fs {
		fs[i] = finding("ruff", "a.py", i+1, model.SeverityBlocker)
	}
	return fs
}

func TestDecorateBatches(t *testing.T) {
	env, doer, got := server(t, nil)
	if err := Decorate(context.Background(), doer, env, report("failed", many(120)...), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	rs := *got
	if len(rs) != 5 {
		t.Fatalf("%d requests", len(rs))
	}
	for i, n := range []int{50, 50, 20} {
		out := rs[i+1].Body.Output
		if len(out.Annotations) != n || out.Summary == "" || out.Annotations[0].Level != "failure" {
			t.Errorf("batch %d: %d annotations", i, len(out.Annotations))
		}
	}
}

func TestDecorateAnnotationLimit(t *testing.T) {
	env, doer, got := server(t, nil)
	if err := Decorate(context.Background(), doer, env, report("failed", many(maxAnnotations+3)...), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	rs := *got
	if len(rs) != maxAnnotations/50+2 {
		t.Fatalf("%d requests", len(rs))
	}
	if s := rs[1].Body.Output.Summary; !strings.Contains(s, "over the annotation limit): 3") {
		t.Errorf("summary does not count the omitted annotations")
	}
}

func TestDecorateDropsInvalidPaths(t *testing.T) {
	env, doer, got := server(t, nil)
	dep := finding("trivy", "", 0, model.SeverityMajor)
	dep.Location.Logical = "pkg@1.0.0"
	r := report("failed", finding("ruff", "../x.py", 1, model.SeverityMajor),
		finding("ruff", "/etc/passwd", 1, model.SeverityMajor), finding("ruff", "ok.py", 1, model.SeverityMajor), dep)
	if err := Decorate(context.Background(), doer, env, r, decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	out := (*got)[1].Body.Output
	if len(out.Annotations) != 1 || out.Annotations[0].Path != "ok.py" {
		t.Errorf("annotations = %+v", out.Annotations)
	}
	if !strings.Contains(out.Summary, "invalid file path): 2") {
		t.Errorf("summary = %s", out.Summary)
	}
}

func TestDecorateCountModeHasNoSecurityAnnotations(t *testing.T) {
	findings := []model.Finding{
		finding("gosec", "secret.go", 1, model.SeverityMajor),
		finding("gitleaks", ".env", 2, model.SeverityBlocker),
		finding("ruff", "a.py", 3, model.SeverityMinor),
	}
	for mode, want := range map[decorate.Mode]int{decorate.CountOnly: 1, decorate.ShowDetails: 2} {
		env, doer, got := server(t, nil)
		if err := Decorate(context.Background(), doer, env, report("failed", findings...), mode); err != nil {
			t.Fatal(err)
		}
		a := (*got)[1].Body.Output.Annotations
		if len(a) != want {
			t.Errorf("%s: annotations = %+v", mode, a)
		}
		for _, x := range a {
			if x.Path == ".env" || (mode == decorate.CountOnly && x.Path != "a.py") {
				t.Errorf("%s: annotation for withheld finding %+v", mode, x)
			}
		}
	}
}

func TestDecorateForbidden(t *testing.T) {
	env, doer, got := server(t, func(_ int, w http.ResponseWriter) bool {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"` + token + `"}`))
		return true
	})
	err := Decorate(context.Background(), doer, env, report("passed"), decorate.ShowDetails)
	if err == nil || !strings.Contains(err.Error(), "checks: write") || strings.Contains(err.Error(), token) {
		t.Errorf("err = %v", err)
	}
	if len(*got) != 1 {
		t.Errorf("%d requests after a refused create", len(*got))
	}
}

func TestDecorateRetriesRateLimit(t *testing.T) {
	env, doer, got := server(t, func(n int, w http.ResponseWriter) bool {
		if n != 1 {
			return false
		}
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	})
	if err := Decorate(context.Background(), doer, env, report("passed"), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 4 {
		t.Errorf("%d requests", len(*got))
	}
}

func TestDecorateErrorMidBatchFailsTheCheck(t *testing.T) {
	for _, status := range []string{"passed", "failed"} {
		env, doer, got := server(t, func(n int, w http.ResponseWriter) bool {
			if n != 3 {
				return false
			}
			w.WriteHeader(http.StatusUnprocessableEntity)
			return true
		})
		if err := Decorate(context.Background(), doer, env, report(status, many(120)...), decorate.ShowDetails); err == nil {
			t.Fatal("no error")
		}
		rs := *got
		last := rs[len(rs)-1]
		if len(rs) != 4 || last.Body.Status != "completed" || last.Body.Conclusion != "failure" {
			t.Errorf("%s: last = %+v of %d", status, last, len(rs))
		}
	}
}

func TestDecorateForkIsSkipped(t *testing.T) {
	env, doer, got := server(t, nil)
	env.Fork = true
	if err := Decorate(context.Background(), doer, env, report("failed"), decorate.ShowDetails); !errors.Is(err, ErrFork) {
		t.Errorf("err = %v", err)
	}
	if len(*got) != 0 {
		t.Errorf("%d requests for a fork", len(*got))
	}
}

func TestDecorateRenderErrorPostsNothing(t *testing.T) {
	env, doer, got := server(t, nil)
	if err := Decorate(context.Background(), doer, env, report("odd"), decorate.ShowDetails); err == nil {
		t.Fatal("no error")
	}
	if len(*got) != 0 {
		t.Errorf("%d requests", len(*got))
	}
}

func getenv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func event(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadEnv(t *testing.T) {
	head := strings.Repeat("a", 40)
	base := map[string]string{"GITHUB_TOKEN": token, "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": sha}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	pr := func(repo, private string) string {
		return event(t, `{"pull_request":{"head":{"sha":"`+head+`","repo":`+repo+`}},"repository":{"private":`+private+`}}`)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want Env
	}{
		"push":         {with(), Env{APIURL: "https://api.github.com", Repo: "o/r", SHA: sha, Token: token}},
		"extra fields": {with("GITHUB_EVENT_PATH", event(t, `{"repository":{"private":true}}`)), Env{APIURL: "https://api.github.com", Repo: "o/r", SHA: sha, Token: token}},
		"pr":           {with("GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", pr(`{"full_name":"O/R","fork":true}`, "false")), Env{APIURL: "https://api.github.com", Repo: "o/r", SHA: head, MergeSHA: sha, Token: token}},
		"fork pr":      {with("GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", pr(`{"full_name":"x/r"}`, "true")), Env{APIURL: "https://api.github.com", Repo: "o/r", SHA: head, MergeSHA: sha, Token: token, Fork: true}},
		"deleted fork": {with("GITHUB_EVENT_NAME", "pull_request_target", "GITHUB_EVENT_PATH", pr(`null`, "true")), Env{APIURL: "https://api.github.com", Repo: "o/r", SHA: head, Token: token, Fork: true}},
		// A fork is skipped, so nothing needed only for posting is required.
		"fork, no token": {with("GITHUB_TOKEN", "", "GITHUB_API_URL", "http://x", "GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", pr(`{"full_name":"x/r"}`, "false")), Env{APIURL: "https://api.github.com", Repo: "o/r", SHA: head, MergeSHA: sha, Fork: true}},
		"ghes":           {with("GITHUB_API_URL", "https://ghe.example/api/v3/"), Env{APIURL: "https://ghe.example/api/v3", Repo: "o/r", SHA: sha, Token: token}},
	} {
		got, err := ReadEnv(getenv(tc.env))
		if err != nil || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v", name, got, err, tc.want)
		}
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"no token":      {with("GITHUB_TOKEN", ""), "GITHUB_TOKEN"},
		"no repo":       {with("GITHUB_REPOSITORY", ""), "GITHUB_REPOSITORY"},
		"dotted repo":   {with("GITHUB_REPOSITORY", "o/.."), "GITHUB_REPOSITORY"},
		"query repo":    {with("GITHUB_REPOSITORY", "o/r?x=1"), "GITHUB_REPOSITORY"},
		"no sha":        {with("GITHUB_SHA", ""), "GITHUB_SHA"},
		"http api":      {with("GITHUB_API_URL", "http://ghe.example/api/v3"), "GITHUB_API_URL"},
		"userinfo api":  {with("GITHUB_API_URL", "https://u:p@ghe.example"), "GITHUB_API_URL"},
		"pr, no event":  {with("GITHUB_EVENT_NAME", "pull_request"), "GITHUB_EVENT_PATH"},
		"pr, bad event": {with("GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", event(t, "{")), "GITHUB_EVENT_PATH"},
		"pr, no head":   {with("GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", event(t, "{}")), "GITHUB_EVENT_PATH"},
	} {
		_, err := ReadEnv(getenv(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), token) {
			t.Errorf("%s: err = %v, want mention of %s", name, err, tc.want)
		}
	}
}

func TestNewClientAllowsOnlyTheAPIHost(t *testing.T) {
	c, err := NewClient(Env{APIURL: "https://ghe.example/api/v3", Token: token})
	if err != nil {
		t.Fatal(err)
	}
	var he *tracker.HostError
	if _, err := c.Do(context.Background(), "GET", "https://evil.example/", nil, nil); !errors.As(err, &he) {
		t.Errorf("err = %v", err)
	}
	if _, err := c.Do(context.Background(), "GET", "http://ghe.example/", nil, nil); err == nil {
		t.Error("plain http allowed")
	}
}
