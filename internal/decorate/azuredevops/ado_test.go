package azuredevops

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gatelo/internal/decorate"
	"gatelo/internal/scanner/gateresult"
	"gatelo/internal/scanner/model"
	"gatelo/internal/tracker"
)

const (
	token   = "ado-test-token-value"
	project = "11111111-1111-1111-1111-111111111111"
	repo    = "22222222-2222-2222-2222-222222222222"
	self    = "aaaaaaaa-0000-0000-0000-000000000001"
	other   = "bbbbbbbb-0000-0000-0000-000000000002"
	source  = "0123456789012345678901234567890123456789"
	prPath  = "/org/" + project + "/_apis/git/repositories/" + repo + "/pullRequests/7"
)

type request struct {
	Method, Path, Query string
	Body                struct {
		State       string `json:"state"`
		Description string `json:"description"`
		TargetURL   string `json:"targetUrl"`
		IterationID int    `json:"iterationId"`
		Context     struct{ Genre, Name string }
		Status      string `json:"status"`
		Content     string `json:"content"`
		Comments    []struct {
			Content     string `json:"content"`
			CommentType int    `json:"commentType"`
		} `json:"comments"`
	}
}

type fake struct {
	iterations, threads    string
	iterPages, threadPages []string       // each a "value" array body; paged when non-empty
	loopIter, loopThread   bool           // always send a continuation token
	fail                   map[string]int // "METHOD path suffix" -> status
	got                    []request
}

func iteration(id, commit string) string {
	return `{"id":` + id + `,"sourceRefCommit":{"commitId":"` + commit + `"}}`
}

func threadJSON(id, author, content string) string {
	c, _ := json.Marshal(content)
	return `{"id":` + id + `,"comments":[{"id":1,"author":{"id":"` + author + `"},"content":` + string(c) + `}]}`
}

func (f *fake) start(t *testing.T) (Env, Doer) {
	t.Helper()
	var iterReq, threadReq int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery}
		if body, _ := io.ReadAll(r.Body); len(body) > 0 {
			if err := json.Unmarshal(body, &req.Body); err != nil {
				t.Errorf("body: %v", err)
			}
		}
		if h := r.Header.Get("Authorization"); h != "Bearer "+token {
			t.Errorf("authorization = %q", h)
		}
		f.got = append(f.got, req)
		for key, status := range f.fail {
			method, suffix, _ := strings.Cut(key, " ")
			if r.Method == method && strings.HasSuffix(r.URL.Path, suffix) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(token))
				return
			}
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/iterations"):
			writePage(w, f.iterPages, f.iterations, f.loopIter, iterReq)
			iterReq++
		case strings.HasSuffix(r.URL.Path, "/connectionData"):
			_, _ = w.Write([]byte(`{"authenticatedUser":{"id":"` + self + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/threads") && r.Method == http.MethodGet:
			writePage(w, f.threadPages, f.threads, f.loopThread, threadReq)
			threadReq++
		default:
			_, _ = w.Write([]byte(`{"id":1}`))
		}
	}))
	t.Cleanup(srv.Close)
	client, err := tracker.NewClient(tracker.Config{
		AllowedHosts:      []string{strings.TrimPrefix(srv.URL, "http://")},
		AuthScheme:        "Bearer",
		Token:             token,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return Env{CollectionURI: srv.URL + "/org/", ProjectID: project, RepositoryID: repo,
		PullRequest: 7, SourceCommit: source, BuildID: 99, Token: token}, client
}

// writePage serves the nth request to a list endpoint. In loop mode every
// response carries a continuation token, so the client runs into the page cap.
// Otherwise each page body in pages is sent in turn, the last without a token;
// with no pages the single body is served once, as the old single-page fake did.
func writePage(w http.ResponseWriter, pages []string, single string, loop bool, n int) {
	body := single
	var token string
	if loop {
		token = "next"
	} else if len(pages) > 0 {
		if n < len(pages) {
			body = pages[n]
		}
		if n < len(pages)-1 {
			token = "next"
		}
	}
	if token != "" {
		w.Header().Set("x-ms-continuationtoken", token)
	}
	_, _ = w.Write([]byte(`{"value":[` + body + `]}`))
}

func report(status string, findings int) *decorate.Report {
	r := &decorate.Report{
		Gate:   gateresult.Result{Schema: gateresult.Schema, Status: status},
		Counts: map[model.Severity]int{},
	}
	for i := range findings {
		r.Findings = append(r.Findings, model.Finding{EngineID: "ruff", EngineRuleID: "R1", Message: "bad",
			Location: model.Location{Path: "a.py", StartLine: i + 1}, Severity: model.SeverityMajor})
		r.Counts[model.SeverityMajor]++
	}
	return r
}

func writes(rs []request) (out []request) {
	for _, r := range rs {
		if r.Method != http.MethodGet {
			out = append(out, r)
		}
	}
	return out
}

func TestDecorateNewThread(t *testing.T) {
	f := &fake{iterations: iteration("1", strings.Repeat("a", 40)) + "," + iteration("2", source)}
	env, doer := f.start(t)
	if err := Decorate(context.Background(), doer, env, report("failed", 2), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	w := writes(f.got)
	if len(w) != 2 {
		t.Fatalf("writes = %+v", w)
	}
	s := w[0]
	if s.Path != prPath+"/iterations/2/statuses" || s.Query != "api-version=7.1" || s.Body.State != "failed" ||
		s.Body.IterationID != 2 || s.Body.Context.Genre != "gatelo" || s.Body.Context.Name != "gate" ||
		s.Body.Description != "Quality gate failed: 2 findings in new code" ||
		s.Body.TargetURL != env.CollectionURI+project+"/_build/results?buildId=99" {
		t.Errorf("status = %+v", s)
	}
	th := w[1]
	if th.Method != "POST" || th.Path != prPath+"/threads" || th.Body.Status != "active" || len(th.Body.Comments) != 1 ||
		th.Body.Comments[0].CommentType != 1 || !strings.HasPrefix(th.Body.Comments[0].Content, decorate.Marker+"\n") {
		t.Errorf("thread = %+v", th)
	}
}

func TestDecoratePassed(t *testing.T) {
	f := &fake{iterations: iteration("1", source)}
	env, doer := f.start(t)
	env.BuildID = 0
	if err := Decorate(context.Background(), doer, env, report("passed", 0), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	w := writes(f.got)
	if len(w) != 2 || w[0].Body.State != "succeeded" || w[0].Body.TargetURL != "" || w[1].Body.Status != "closed" {
		t.Errorf("writes = %+v", w)
	}
}

func TestDecorateUpdatesOwnThreadOnly(t *testing.T) {
	marked := decorate.Marker + "\nold"
	f := &fake{
		iterations: iteration("1", source),
		threads: threadJSON("3", other, marked) + "," + threadJSON("4", self, "quoting "+decorate.Marker) + "," +
			`{"id":5,"isDeleted":true,"comments":[{"id":1,"author":{"id":"` + self + `"},"content":"` + decorate.Marker + `"}]},` +
			threadJSON("6", strings.ToUpper(self), marked),
	}
	env, doer := f.start(t)
	if err := Decorate(context.Background(), doer, env, report("failed", 1), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	w := writes(f.got)
	if len(w) != 3 || w[1].Method != "PATCH" || w[1].Path != prPath+"/threads/6/comments/1" ||
		!strings.Contains(w[1].Body.Content, "quality gate: failed") ||
		w[2].Method != "PATCH" || w[2].Path != prPath+"/threads/6" || w[2].Body.Status != "active" {
		t.Errorf("writes = %+v", w)
	}
}

func TestDecorateIgnoresOthersMarker(t *testing.T) {
	f := &fake{iterations: iteration("1", source), threads: threadJSON("3", other, decorate.Marker+"\nforged")}
	env, doer := f.start(t)
	if err := Decorate(context.Background(), doer, env, report("passed", 0), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	if w := writes(f.got); len(w) != 2 || w[1].Method != "POST" {
		t.Errorf("writes = %+v", w)
	}
}

func TestDecoratePagedThreads(t *testing.T) {
	// The marker thread is on the second page; the client must follow the
	// continuation token, update that thread, and not post a duplicate.
	marked := decorate.Marker + "\nold"
	f := &fake{
		iterations:  iteration("1", source),
		threadPages: []string{threadJSON("3", other, "no marker"), threadJSON("6", self, marked)},
	}
	env, doer := f.start(t)
	if err := Decorate(context.Background(), doer, env, report("failed", 1), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	w := writes(f.got)
	if len(w) != 3 {
		t.Fatalf("writes = %+v", w)
	}
	if w[0].Path != prPath+"/iterations/1/statuses" {
		t.Errorf("status = %+v", w[0])
	}
	if w[1].Method != "PATCH" || w[1].Path != prPath+"/threads/6/comments/1" ||
		!strings.Contains(w[1].Body.Content, "quality gate: failed") {
		t.Errorf("comment = %+v", w[1])
	}
	if w[2].Method != "PATCH" || w[2].Path != prPath+"/threads/6" || w[2].Body.Status != "active" {
		t.Errorf("thread = %+v", w[2])
	}
	for _, r := range w {
		if r.Method == "POST" && r.Path == prPath+"/threads" {
			t.Errorf("thread duplicated across pages: %+v", r)
		}
	}
}

func TestDecorateContinuationCapFailsClosed(t *testing.T) {
	// A token that never goes away must stop at the page cap and post nothing.
	f := &fake{iterations: iteration("1", source), loopIter: true}
	env, doer := f.start(t)
	err := Decorate(context.Background(), doer, env, report("passed", 0), decorate.ShowDetails)
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("err = %v", err)
	}
	if w := writes(f.got); len(w) != 0 {
		t.Errorf("posted %+v", w)
	}
	if len(f.got) != maxPages {
		t.Errorf("requests = %d, want %d", len(f.got), maxPages)
	}
}

func TestDecorateStaleBuildKeepsTheNewerSummary(t *testing.T) {
	f := &fake{iterations: iteration("1", source) + "," + iteration("2", strings.Repeat("a", 40))}
	env, doer := f.start(t)
	if err := Decorate(context.Background(), doer, env, report("passed", 0), decorate.ShowDetails); err != nil {
		t.Fatal(err)
	}
	if w := writes(f.got); len(w) != 1 || w[0].Path != prPath+"/iterations/1/statuses" {
		t.Errorf("writes = %+v", w)
	}
}

func TestDecorateWithoutIterationPostsNothing(t *testing.T) {
	for name, f := range map[string]*fake{
		"none":         {},
		"other commit": {iterations: iteration("1", strings.Repeat("a", 40))},
		"read fails":   {fail: map[string]int{"GET /iterations": http.StatusInternalServerError}},
	} {
		env, doer := f.start(t)
		if err := Decorate(context.Background(), doer, env, report("passed", 0), decorate.ShowDetails); err == nil {
			t.Errorf("%s: no error", name)
		}
		if w := writes(f.got); len(w) != 0 {
			t.Errorf("%s: posted %+v", name, w)
		}
	}
}

func TestDecorateForbidden(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusUnauthorized, http.StatusNonAuthoritativeInfo} {
		f := &fake{iterations: iteration("1", source), fail: map[string]int{"POST /statuses": status}}
		env, doer := f.start(t)
		err := Decorate(context.Background(), doer, env, report("passed", 0), decorate.ShowDetails)
		if err == nil || !strings.Contains(err.Error(), "Contribute to pull requests") || strings.Contains(err.Error(), token) {
			t.Errorf("%d: err = %v", status, err)
		}
		if w := writes(f.got); len(w) != 1 {
			t.Errorf("%d: writes = %+v", status, w)
		}
	}
}

func TestDecorateForkAndRenderError(t *testing.T) {
	f := &fake{iterations: iteration("1", source)}
	env, doer := f.start(t)
	if err := Decorate(context.Background(), doer, env, report("odd", 0), decorate.ShowDetails); err == nil {
		t.Error("render: no error")
	}
	env.Fork = true
	if err := Decorate(context.Background(), doer, env, report("passed", 0), decorate.ShowDetails); !errors.Is(err, ErrFork) {
		t.Errorf("fork: %v", err)
	}
	if len(f.got) != 0 {
		t.Errorf("requests = %+v", f.got)
	}
}

func TestReadEnv(t *testing.T) {
	base := map[string]string{
		"SYSTEM_COLLECTIONURI": "https://dev.azure.example/org", "SYSTEM_TEAMPROJECTID": project,
		"BUILD_REPOSITORY_ID": repo, "SYSTEM_PULLREQUEST_PULLREQUESTID": "7",
		"SYSTEM_PULLREQUEST_SOURCECOMMITID": source, "SYSTEM_ACCESSTOKEN": token, "BUILD_BUILDID": "99",
	}
	got, err := ReadEnv(func(k string) string { return base[k] })
	want := Env{CollectionURI: "https://dev.azure.example/org/", ProjectID: project, RepositoryID: repo,
		PullRequest: 7, SourceCommit: source, BuildID: 99, Token: token}
	if err != nil || got != want {
		t.Fatalf("%+v, %v", got, err)
	}
	fork, err := ReadEnv(func(k string) string {
		if k == "SYSTEM_PULLREQUEST_ISFORK" {
			return "True"
		}
		return base[k]
	})
	if err != nil || !fork.Fork {
		t.Errorf("fork = %+v, %v", fork, err)
	}
	// A fork build is given no secrets: it is skipped, whatever else is missing.
	for _, v := range []string{"", "$(System.AccessToken)"} {
		bare, err := ReadEnv(func(k string) string {
			return map[string]string{"SYSTEM_PULLREQUEST_ISFORK": "True", "SYSTEM_ACCESSTOKEN": v}[k]
		})
		if err != nil || bare != (Env{Fork: true}) {
			t.Errorf("fork without token %q = %+v, %v", v, bare, err)
		}
	}
	for name, bad := range map[string][]string{
		"SYSTEM_COLLECTIONURI":              {"", "http://x/org/", "https://u@x/org/", "https://x/org/?a=1"},
		"SYSTEM_TEAMPROJECTID":              {"", "..", "a/b"},
		"BUILD_REPOSITORY_ID":               {"", "../x"},
		"SYSTEM_PULLREQUEST_PULLREQUESTID":  {"", "0", "-1", "7/x"},
		"SYSTEM_PULLREQUEST_SOURCECOMMITID": {"", "main"},
		"SYSTEM_ACCESSTOKEN":                {"", "$(System.AccessToken)"},
	} {
		for _, v := range bad {
			_, err := ReadEnv(func(k string) string {
				if k == name {
					return v
				}
				return base[k]
			})
			if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), token) {
				t.Errorf("%s=%q: %v", name, v, err)
			}
		}
	}
}

func TestNewClientAllowsOnlyTheCollectionHost(t *testing.T) {
	c, err := NewClient(Env{CollectionURI: "https://dev.azure.example/org/", Token: token})
	if err != nil {
		t.Fatal(err)
	}
	var he *tracker.HostError
	if _, err := c.Do(context.Background(), "GET", "https://evil.example/", nil, nil); !errors.As(err, &he) {
		t.Errorf("err = %v", err)
	}
}
