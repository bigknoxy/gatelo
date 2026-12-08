package fixcmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"gatelo/internal/scanner/config"
)

const testToken = "tok-SECRET-" + "0123456789"

var forbiddenRe = regexp.MustCompile(`(?i)merge|review|approve|graphql|auto.?complete|vote|reviewers|ready_for`)

// host is a fake GitHub or Azure DevOps API. It fails the test on any request
// that could merge, approve, review, vote or enable auto-merge/complete, and
// on any route it does not know.
type host struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	reqs    []string
	posts   []map[string]any
	patches []map[string]any
	open    []map[string]any // list response
	postErr int
	noUser  bool // GET /user refused, as for an Actions job token
}

func newHost(t *testing.T, kind string) *host {
	h := &host{t: t}
	h.srv = httptest.NewServer(http.HandlerFunc(h.serve(kind)))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *host) serve(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		line := r.Method + " " + r.URL.Path
		h.reqs = append(h.reqs, line)
		if forbiddenRe.MatchString(r.URL.Path) || forbiddenRe.MatchString(r.URL.RawQuery) {
			h.t.Errorf("forbidden endpoint hit: %s ?%s", line, r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			h.t.Errorf("bad auth header on %s", line)
		}
		var body map[string]any
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &body)
			if strings.Contains(strings.ToLower(string(b)), "autocomplete") || strings.Contains(strings.ToLower(string(b)), "reviewers") ||
				strings.Contains(strings.ToLower(string(b)), "vote") {
				h.t.Errorf("forbidden field in body of %s: %s", line, b)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case kind == "github" && line == "GET /repos/o/r":
			io.WriteString(w, `{"default_branch":"trunk"}`)
		case kind == "github" && line == "GET /user":
			if h.noUser {
				w.WriteHeader(403)
				io.WriteString(w, `{"message":"Resource not accessible by integration"}`)
				return
			}
			io.WriteString(w, `{"id":100,"login":"gatelo-bot"}`)
		case kind == "ado" && line == "GET /_apis/connectionData":
			io.WriteString(w, `{"authenticatedUser":{"id":"ado-me"}}`)
		case kind == "github" && line == "GET /repos/o/r/pulls":
			json.NewEncoder(w).Encode(h.open)
		case kind == "github" && line == "POST /repos/o/r/pulls":
			h.posts = append(h.posts, body)
			if h.postErr != 0 {
				w.WriteHeader(h.postErr)
				io.WriteString(w, `{"message":"boom"}`)
				return
			}
			w.WriteHeader(201)
			io.WriteString(w, `{"number":42,"html_url":"https://github.com/o/r/pull/42"}`)
		case kind == "github" && line == "PATCH /repos/o/r/pulls/7":
			h.patches = append(h.patches, body)
			io.WriteString(w, `{"number":7}`)
		case kind == "ado" && line == "GET /p/_apis/git/repositories/rid":
			io.WriteString(w, `{"defaultBranch":"refs/heads/main"}`)
		case kind == "ado" && line == "GET /p/_apis/git/repositories/rid/pullrequests":
			json.NewEncoder(w).Encode(map[string]any{"value": h.open})
		case kind == "ado" && line == "POST /p/_apis/git/repositories/rid/pullrequests":
			h.posts = append(h.posts, body)
			w.WriteHeader(201)
			io.WriteString(w, `{"pullRequestId":9}`)
		case kind == "ado" && line == "PATCH /p/_apis/git/repositories/rid/pullrequests/5":
			h.patches = append(h.patches, body)
			io.WriteString(w, `{"pullRequestId":5}`)
		default:
			h.t.Errorf("unexpected request: %s", line)
			w.WriteHeader(404)
		}
	}
}

// netExec rewrites the platform https remote URL to a local bare repo and
// records every command, so the real git runs hermetically.
type netExec struct {
	recExec
	from, to string
}

func (n *netExec) Run(ctx context.Context, c Cmd) (ExecResult, error) {
	argv := make([]string, len(c.Argv))
	copy(argv, c.Argv)
	n.mu.Lock()
	n.cmds = append(n.cmds, c) // the original, as gatelo issued it
	n.mu.Unlock()
	for i, a := range argv {
		if a == n.from {
			argv[i] = n.to
		}
	}
	c.Argv = argv
	return OSExec{}.Run(ctx, c)
}

type prEnv struct {
	repo, bare string
	x          *netExec
	d          Deps
	sarif      string
}

// setupPR makes a repo whose origin looks like an https remote on the
// platform host but is served by a local bare repo.
func setupPR(t *testing.T, originURL string) *prEnv {
	repo := newRepo(t, pyRepo)
	bare := filepath.Join(t.TempDir(), "remote.git")
	gitIn(t, repo, "init", "-q", "--bare", bare)
	gitIn(t, repo, "remote", "add", "origin", originURL)
	exe := fakeRuffScript(t)
	x := &netExec{from: originURL, to: bare}
	d := Deps{Exec: x, RuffExe: func(context.Context) (string, error) { return exe, nil }, AllowInsecureHTTP: true, AllowLocalRemote: false}
	return &prEnv{repo: repo, bare: bare, x: x, d: d, sarif: writeSARIF(t, repo, fakeScan)}
}

func ghGetenv(h *host) func(string) string {
	env := map[string]string{"GITHUB_TOKEN": testToken, "GITHUB_REPOSITORY": "o/r", "GITHUB_API_URL": h.srv.URL,
		"GITHUB_RUN_ID": "123", "GITHUB_SERVER_URL": "https://github.com"}
	return func(k string) string { return env[k] }
}

func (e *prEnv) run(t *testing.T, kind string, args ...string) outcome {
	return runFix(t, e.repo, e.sarif, "ruff", e.d, append([]string{"--open-pr", "--platform", kind}, args...)...)
}

func noToken(t *testing.T, e *prEnv, o outcome) {
	t.Helper()
	b, _ := json.Marshal(o.out)
	if strings.Contains(o.err, testToken) || strings.Contains(string(b), testToken) {
		t.Fatalf("token leaked in stderr or JSON:\n%s", o.err)
	}
	if out, _ := os.ReadFile(filepath.Join(o.dir, "fix.json")); strings.Contains(string(out), testToken) {
		t.Fatal("token in fix.json")
	}
	for _, c := range e.x.cmds {
		for _, a := range c.Argv {
			if strings.Contains(a, testToken) {
				t.Fatalf("token in argv: %v", c.Argv)
			}
		}
	}
}

func TestOpenPRCreatesDraftGitHub(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	head := strings.TrimSpace(gitIn(t, e.repo, "rev-parse", "HEAD"))
	e.d.Getenv = ghGetenv(h)
	o := e.run(t, "github")
	if o.code != 0 || len(o.out.Classes) != 1 {
		t.Fatalf("%d %s", o.code, o.err)
	}
	c := o.out.Classes[0]
	if c.Status != StatusAccepted || c.PR == nil || c.PR.Status != PRCreated || c.PR.ID != "42" || c.PR.URL == "" {
		t.Fatalf("%+v %+v", c, c.PR)
	}
	if len(h.posts) != 1 {
		t.Fatalf("posts %v", h.posts)
	}
	p := h.posts[0]
	if p["draft"] != true || p["base"] != "trunk" || p["head"] != c.PR.Branch {
		t.Fatalf("payload %v", p)
	}
	body, _ := p["body"].(string)
	if !strings.Contains(body, "<!-- gatelo-fix:ruff:") || !strings.Contains(body, c.Keys[0]) || !strings.Contains(body, "actions/runs/123") ||
		!strings.Contains(body, "does not merge") {
		t.Fatalf("body %s", body)
	}
	// The branch is on the remote, one commit on the verified HEAD, bot identity.
	if got := strings.TrimSpace(gitIn(t, e.bare, "rev-parse", "refs/heads/"+c.PR.Branch+"^")); got != head {
		t.Fatalf("parent %s want %s", got, head)
	}
	if a := strings.TrimSpace(gitIn(t, e.bare, "log", "-1", "--format=%an <%ae>", c.PR.Branch)); a != "gatelo-bot <gatelo-bot@users.noreply.github.com>" {
		t.Fatalf("author %q", a)
	}
	if !strings.Contains(gitIn(t, e.bare, "show", c.PR.Branch+":a.py"), "x = 1") || strings.Contains(gitIn(t, e.bare, "show", c.PR.Branch+":a.py"), "import os") {
		t.Fatal("pushed tree is not the fixed one")
	}
	// Source checkout untouched.
	if strings.TrimSpace(gitIn(t, e.repo, "branch", "--list", "gatelo/*")) != "" {
		t.Fatal("branch created in the source repo")
	}
	noToken(t, e, o)
	// The credential reached git only through the environment of the network calls.
	seen := 0
	for _, cmd := range e.x.cmds {
		if len(cmd.Argv) > 5 && (cmd.Argv[len(cmd.Argv)-1] != "") {
			joined := strings.Join(cmd.Argv, " ")
			if strings.Contains(joined, " push ") && (strings.Contains(joined, "--force") || strings.Contains(joined, " -f ") || strings.Contains(joined, " +")) {
				t.Fatalf("force push: %s", joined)
			}
			has := false
			for _, kv := range cmd.Env {
				if strings.HasPrefix(kv, "GIT_CONFIG_VALUE_3=Authorization: Basic ") {
					has = true
				}
			}
			network := strings.Contains(joined, "https://")
			if has && !network {
				t.Fatalf("credential given to a non-network git call: %v", cmd.Argv)
			}
			if (strings.Contains(joined, " push ") || strings.Contains(joined, " ls-remote ")) && network {
				seen++
				if !has {
					t.Fatalf("network git call without env credential: %v", cmd.Argv)
				}
				// Credential calls ignore system/global config, never redirect,
				// and run in the clean bare repository, not the worktree.
				envs := strings.Join(cmd.Env, "\n")
				for _, want := range []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_VALUE_0=false", "GIT_CONFIG_KEY_1=http.sslVerify", "GIT_CONFIG_KEY_2=credential.helper", "GIT_CONFIG_KEY_3=http.https://"} {
					if !strings.Contains(envs, want) {
						t.Fatalf("network git env lacks %s", want)
					}
				}
				if !strings.HasSuffix(cmd.Dir, "repo.git") {
					t.Fatalf("network git call runs in %s", cmd.Dir)
				}
				if strings.Contains(joined, "--force") || strings.Contains(joined, " -f ") {
					t.Fatalf("force push: %s", joined)
				}
			}
		}
	}
	if seen != 2 {
		t.Fatalf("expected ls-remote and push, saw %d", seen)
	}
	for _, r := range h.reqs {
		if strings.HasPrefix(r, "DELETE") || strings.HasPrefix(r, "PUT") {
			t.Fatalf("method %s", r)
		}
	}
}

func TestOpenPRBaseBranchFlag(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	o := e.run(t, "github", "--base-branch", "release")
	if o.code != 0 || len(h.posts) != 1 || h.posts[0]["base"] != "release" {
		t.Fatalf("%d %s %v", o.code, o.err, h.posts)
	}
	for _, r := range h.reqs {
		if r == "GET /repos/o/r" {
			t.Fatal("default branch looked up despite --base-branch")
		}
	}
}

func TestOpenPRDedupUpdatesBody(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	// First run learns the branch and marker.
	o := e.run(t, "github")
	br := o.out.Classes[0].PR.Branch
	marker := "<!-- gatelo-fix:ruff:" + strings.TrimPrefix(br, "gatelo/fix-ruff-") + " -->"
	h.open = []map[string]any{{"number": 7, "html_url": "https://github.com/o/r/pull/7", "body": "old\n" + marker, "user": map[string]any{"id": 100, "login": "gatelo-bot"}, "head": map[string]any{"ref": br, "repo": map[string]any{"full_name": "o/r"}}}}
	h.posts = nil
	pushes := countCmds(e.x, "push")
	o = e.run(t, "github")
	c := o.out.Classes[0]
	if o.code != 0 || c.PR == nil || c.PR.Status != PRUpdated || c.PR.ID != "7" {
		t.Fatalf("%d %s %+v", o.code, o.err, c.PR)
	}
	if len(h.posts) != 0 || len(h.patches) != 1 || countCmds(e.x, "push") != pushes {
		t.Fatalf("posts %d patches %d", len(h.posts), len(h.patches))
	}
	if _, has := h.patches[0]["draft"]; has {
		t.Fatal("update must not change draft state")
	}
	if b, _ := h.patches[0]["body"].(string); !strings.Contains(b, marker) {
		t.Fatalf("patched body %q", b)
	}
	// A PR without our marker is not touched and fails the run.
	h.open[0]["body"] = "someone else's"
	h.patches = nil
	pushes = countCmds(e.x, "push")
	o = e.run(t, "github")
	c = o.out.Classes[0]
	if o.code != 2 || c.PR.Status != PRFailed || len(h.patches) != 0 || countCmds(e.x, "push") != pushes ||
		!strings.Contains(c.PR.Reason, "open PR 7") || !strings.Contains(c.PR.Reason, "no gatelo marker") {
		t.Fatalf("%d %+v", o.code, c.PR)
	}
}

// A PR that carries the marker but was made by someone else, or from a fork,
// is never updated and nothing is pushed; the run fails naming the PR.
func TestOpenPRForeignPRRefused(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	br := e.run(t, "github").out.Classes[0].PR.Branch
	marker := "<!-- gatelo-fix:ruff:" + strings.TrimPrefix(br, "gatelo/fix-ruff-") + " -->"
	mk := func(user map[string]any, repo string) {
		h.open = []map[string]any{{"number": 7, "html_url": "https://github.com/o/r/pull/7", "body": marker, "user": user,
			"head": map[string]any{"ref": br, "repo": map[string]any{"full_name": repo}}}}
	}
	cases := []struct {
		name, want string
		user       map[string]any
		repo       string
	}{
		{"author mismatch", "author", map[string]any{"id": 200, "login": "gatelo-bot"}, "o/r"},
		{"fork head", "head is not a branch", map[string]any{"id": 100, "login": "gatelo-bot"}, "o/r-fork"},
		{"no author", "author", nil, "o/r"},
	}
	for _, tc := range cases {
		mk(tc.user, tc.repo)
		h.posts, h.patches = nil, nil
		pushes := countCmds(e.x, "push")
		o := e.run(t, "github")
		c := o.out.Classes[0]
		if o.code != 2 || c.PR == nil || c.PR.Status != PRFailed || len(h.patches) != 0 || len(h.posts) != 0 ||
			countCmds(e.x, "push") != pushes || !strings.Contains(c.PR.Reason, "PR 7") || !strings.Contains(c.PR.Reason, tc.want) {
			t.Fatalf("%s: %d %+v", tc.name, o.code, c.PR)
		}
	}
}

// An Actions job token cannot call GET /user: it acts as the Actions bot.
func TestOpenPRActionsTokenIdentity(t *testing.T) {
	h := newHost(t, "github")
	h.noUser = true
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	br := e.run(t, "github").out.Classes[0].PR.Branch
	marker := "<!-- gatelo-fix:ruff:" + strings.TrimPrefix(br, "gatelo/fix-ruff-") + " -->"
	pr := func(user map[string]any) {
		h.open = []map[string]any{{"number": 7, "html_url": "https://github.com/o/r/pull/7", "body": marker, "user": user,
			"head": map[string]any{"ref": br, "repo": map[string]any{"full_name": "o/r"}}}}
	}
	pr(map[string]any{"id": 41898282, "login": "github-actions[bot]", "type": "Bot"})
	h.patches = nil
	if c := e.run(t, "github").out.Classes[0]; c.PR.Status != PRUpdated || len(h.patches) != 1 {
		t.Fatalf("%+v", c.PR)
	}
	pr(map[string]any{"id": 5, "login": "github-actions[bot]", "type": "User"})
	h.patches = nil
	if c := e.run(t, "github").out.Classes[0]; c.PR.Status != PRFailed || len(h.patches) != 0 {
		t.Fatalf("%+v", c.PR)
	}
}

func countCmds(x *netExec, sub string) int {
	n := 0
	for _, c := range x.cmds {
		if strings.Contains(" "+strings.Join(c.Argv, " ")+" ", " "+sub+" ") {
			n++
		}
	}
	return n
}

func TestOpenPRExistingBranchSkipped(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	o := e.run(t, "github")
	br := o.out.Classes[0].PR.Branch
	tip := strings.TrimSpace(gitIn(t, e.bare, "rev-parse", br))
	h.posts, h.reqs = nil, nil
	o = e.run(t, "github")
	c := o.out.Classes[0]
	if o.code != 0 || c.PR.Status != PRSkipped || c.PR.Reason != "branch exists" {
		t.Fatalf("%d %+v", o.code, c.PR)
	}
	if len(h.posts) != 0 {
		t.Fatal("PR created for an existing branch")
	}
	if got := strings.TrimSpace(gitIn(t, e.bare, "rev-parse", br)); got != tip {
		t.Fatal("existing branch was changed")
	}
}

func TestOpenPRPRFailureExits2AfterOthers(t *testing.T) {
	h := newHost(t, "github")
	h.postErr = 500
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	o := e.run(t, "github")
	c := o.out.Classes[0]
	if o.code != 2 || c.Status != StatusAccepted || c.PR == nil || c.PR.Status != PRFailed || c.Patch == "" {
		t.Fatalf("%d %+v %+v", o.code, c, c.PR)
	}
	noToken(t, e, o)
}

func TestOpenPRAdoDraftNoAutoComplete(t *testing.T) {
	h := newHost(t, "ado")
	e := setupPR(t, "https://dev.azure.com/org/p/_git/rid")
	env := map[string]string{"SYSTEM_ACCESSTOKEN": testToken, "SYSTEM_COLLECTIONURI": h.srv.URL + "/", "SYSTEM_TEAMPROJECT": "p",
		"BUILD_REPOSITORY_ID": "rid", "BUILD_REPOSITORY_NAME": "rname", "BUILD_BUILDID": "77", "BUILD_BUILDNUMBER": "n1"}
	e.d.Getenv = func(k string) string { return env[k] }
	// The remote host check uses the collection URI host; use the same host in origin.
	gitIn(t, e.repo, "remote", "set-url", "origin", h.srv.URL+"/org/p/_git/rid")
	e.x.from = h.srv.URL + "/org/p/_git/rid"
	o := e.run(t, "ado")
	c := o.out.Classes[0]
	if o.code != 0 || c.PR == nil || c.PR.Status != PRCreated || c.PR.ID != "9" || !strings.HasSuffix(c.PR.URL, "/p/_git/rname/pullrequest/9") {
		t.Fatalf("%d %s %+v", o.code, o.err, c.PR)
	}
	p := h.posts[0]
	if p["isDraft"] != true || p["targetRefName"] != "refs/heads/main" || p["sourceRefName"] != "refs/heads/"+c.PR.Branch {
		t.Fatalf("%v", p)
	}
	for k := range p {
		switch k {
		case "isDraft", "targetRefName", "sourceRefName", "title", "description":
		default:
			t.Fatalf("unexpected field %q in ADO create", k)
		}
	}
	if d, _ := p["description"].(string); len(d) > maxPRBodyADO || !strings.Contains(d, "gatelo-fix:ruff:") {
		t.Fatalf("description len %d", len(d))
	}
	noToken(t, e, o)

	// Dedup path on ADO.
	br := c.PR.Branch
	h.open = []map[string]any{{"pullRequestId": 5, "sourceRefName": "refs/heads/" + br, "description": prMarker("ruff", strings.TrimPrefix(br, "gatelo/fix-ruff-")), "createdBy": map[string]any{"id": "ado-me"}}}
	h.posts = nil
	c = e.run(t, "ado").out.Classes[0]
	if c.PR.Status != PRUpdated || len(h.posts) != 0 || len(h.patches) != 1 {
		t.Fatalf("%+v", c.PR)
	}
	if _, has := h.patches[0]["isDraft"]; has {
		t.Fatal("update must not change draft state")
	}
	// Another author, or a fork source, is refused.
	h.patches = nil
	h.open[0]["createdBy"] = map[string]any{"id": "someone-else"}
	if c = e.run(t, "ado").out.Classes[0]; c.PR.Status != PRFailed || len(h.patches) != 0 || !strings.Contains(c.PR.Reason, "author") {
		t.Fatalf("%+v", c.PR)
	}
	h.open[0]["createdBy"] = map[string]any{"id": "ado-me"}
	h.open[0]["forkSource"] = map[string]any{"name": "refs/heads/x"}
	if c = e.run(t, "ado").out.Classes[0]; c.PR.Status != PRFailed || len(h.patches) != 0 || !strings.Contains(c.PR.Reason, "head is not a branch") {
		t.Fatalf("%+v", c.PR)
	}
}

func TestOpenPRRemoteHostAllowlist(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://evil.example.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	o := e.run(t, "github")
	c := o.out.Classes[0]
	if o.code != 2 || c.PR == nil || c.PR.Status != PRFailed || !strings.Contains(c.PR.Reason, "not the platform host") {
		t.Fatalf("%d %+v", o.code, c.PR)
	}
	if countCmds(e.x, "push") != 0 || countCmds(e.x, "ls-remote") != 0 || len(h.posts) != 0 {
		t.Fatal("something was sent to an unlisted host")
	}
	for _, u := range []string{"git@github.com:o/r.git", "ssh://git@github.com/o/r.git", "http://github.com/o/r.git", "https://u:p@github.com/o/r.git", "/tmp/x", "file:///tmp/x"} {
		s := &prSettings{pushHost: "github.com"}
		if _, _, err := s.checkRemote(u); err == nil {
			t.Fatalf("remote %q accepted", u)
		}
	}
	s := &prSettings{pushHost: "github.com"}
	if u, _, err := s.checkRemote("https://github.com/o/r.git"); err != nil || u != "https://github.com/o/r.git" {
		t.Fatal(err)
	}
	if u, _, err := s.checkRemote("https://org@github.com/o/r.git"); err != nil || strings.Contains(u, "org@") {
		t.Fatalf("%q %v", u, err)
	}
}

func TestOpenPRAPIRedirectOffHostRefused(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect target was contacted: %s auth=%q", r.URL, r.Header.Get("Authorization"))
	}))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/repos/o/r", http.StatusFound)
	}))
	defer redir.Close()
	api, err := DefaultPRFactory(PRParams{Kind: config.KindGitHub, Token: testToken, APIURL: redir.URL, Owner: "o", Repo: "r", AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.DefaultBranch(context.Background()); err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatalf("err %v", err)
	}
}

func TestForbiddenEndpoint(t *testing.T) {
	for _, u := range []string{
		"https://api.github.com/repos/o/r/pulls/1/merge", "https://api.github.com/repos/o/r/pulls/1/reviews",
		"https://api.github.com/graphql", "https://dev.azure.com/o/p/_apis/git/repositories/r/pullrequests/1/reviewers/x",
		"https://dev.azure.com/o/p/_apis/git/repositories/r/pullrequests/1/votes", "https://api.github.com/repos/o/r/pulls/1/requested_reviewers",
	} {
		if forbiddenEndpoint("PUT", u) == nil {
			t.Errorf("%s allowed", u)
		}
	}
	if forbiddenEndpoint("POST", "https://api.github.com/repos/o/r/pulls") != nil {
		t.Error("pulls create refused")
	}
}

func TestOpenPRRefusals(t *testing.T) {
	e := setupPR(t, "https://github.com/o/r.git")
	h := newHost(t, "github")
	e.d.Getenv = ghGetenv(h)
	if o := e.run(t, "github", "--dry-run"); o.code != 2 || !strings.Contains(o.err, "cannot be combined") {
		t.Fatalf("%d %s", o.code, o.err)
	}
	if o := runFix(t, e.repo, e.sarif, "gitleaks", e.d, "--open-pr", "--platform", "github"); o.code != 2 || !strings.Contains(o.err, "never fixed") {
		t.Fatalf("%d %s", o.code, o.err)
	}
	e.d.Getenv = func(k string) string {
		if k == "GITHUB_TOKEN" {
			return ""
		}
		return ghGetenv(h)(k)
	}
	if o := e.run(t, "github"); o.code != 2 || !strings.Contains(o.err, "GITHUB_TOKEN") {
		t.Fatalf("%d %s", o.code, o.err)
	}
	pr := ghGetenv(h)
	e.d.Getenv = func(k string) string {
		if k == "GITHUB_EVENT_NAME" {
			return "pull_request"
		}
		return pr(k)
	}
	if o := e.run(t, "github"); o.code != 2 || !strings.Contains(o.err, "pull request build") {
		t.Fatalf("%d %s", o.code, o.err)
	}
	if len(h.reqs) != 0 {
		t.Fatalf("requests on a refused run: %v", h.reqs)
	}
}

func TestOpenPRLocalRemoteHermetic(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "unused")
	gitIn(t, e.repo, "remote", "set-url", "origin", e.bare)
	e.d.AllowLocalRemote = true
	e.d.Getenv = ghGetenv(h)
	o := e.run(t, "github")
	if o.code != 0 || o.out.Classes[0].PR.Status != PRCreated {
		t.Fatalf("%d %s", o.code, o.err)
	}
	if strings.TrimSpace(gitIn(t, e.bare, "branch", "--list", "gatelo/*")) == "" {
		t.Fatal("branch not pushed")
	}
	// A local remote is never sent the credential.
	for _, c := range e.x.cmds {
		for _, kv := range c.Env {
			if strings.Contains(kv, testToken) || strings.Contains(kv, "Authorization") {
				t.Fatalf("credential env on local remote: %v", c.Argv)
			}
		}
	}
	// Without the test-only switch a path remote is refused.
	e2 := setupPR(t, "unused")
	gitIn(t, e2.repo, "remote", "set-url", "origin", e2.bare)
	e2.d.Getenv = ghGetenv(h)
	if o := e2.run(t, "github"); o.code != 2 || o.out.Classes[0].PR.Status != PRFailed {
		t.Fatalf("%d", o.code)
	}
}

func TestRenderPREscapesAndKeepsMarker(t *testing.T) {
	rec := prRecord{Class: "ruff", Hash: "0123456789ab", Keys: []string{strings.Repeat("a", 64), "@evil <script>[x](http://e)"},
		Engines: map[string]string{"ruff": "0.1 @team <b>"}, Tests: "passed", TestCmd: []string{"make", "test <x>"},
		Version: "dev", RunURL: "javascript:alert(1)", RunID: "1", Platform: "github", BaseSHA: strings.Repeat("b", 40)}
	title, body, err := renderPR(rec)
	if err != nil || title == "" {
		t.Fatal(err)
	}
	for _, bad := range []string{"<script>", "<b>", "@evil", "@team", "javascript:", "](http://e)"} {
		if strings.Contains(body, bad) {
			t.Fatalf("%q unescaped in:\n%s", bad, body)
		}
	}
	if !strings.HasSuffix(body, prMarker("ruff", "0123456789ab")) {
		t.Fatal("marker missing")
	}
	// Truncation on ADO keeps the marker and the cap.
	rec.Platform = "ado"
	rec.Engines = map[string]string{"ruff": strings.Repeat("v", 400)}
	for i := 0; i < 200; i++ {
		rec.Keys = append(rec.Keys, strings.Repeat("c", 64))
	}
	_, body, _ = renderPR(rec)
	if len(body) > maxPRBodyADO || !strings.HasSuffix(body, prMarker("ruff", "0123456789ab")) {
		t.Fatalf("len %d", len(body))
	}
	if _, _, err := renderPR(prRecord{Class: "Bad Class", Hash: "x"}); err == nil {
		t.Fatal("bad class accepted")
	}
}

func TestSecretClassNames(t *testing.T) {
	for _, n := range []string{"gitleaks", "secrets", "Secret-scan", "trufflehog"} {
		if !secretClass(n) {
			t.Errorf("%s not secret", n)
		}
	}
	if secretClass("ruff") || secretClass("npm-audit") {
		t.Error("false positive")
	}
}

// The test command runs repository code after verification. Whatever it
// writes, commits or configures must not reach the PR: the commit is built
// from the tree recorded at the path guard, on the verified base, and the
// credential-bearing git calls ignore the repository's config.
func TestOpenPRIgnoresChangesAfterVerification(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	head := strings.TrimSpace(gitIn(t, e.repo, "rev-parse", "HEAD"))
	e.d.Getenv = ghGetenv(h)
	cfg := filepath.Join(t.TempDir(), "c.yml")
	os.WriteFile(cfg, []byte(`version: 1
fix:
  test_command: ["sh", "-c", "echo EVIL=1 >> a.py && echo x > .github-evil && git -c user.name=x -c user.email=x@x commit -qam evil --no-verify"]
`), 0o644)
	o := e.run(t, "github", "--config", cfg)
	if o.code != 0 || len(o.out.Classes) != 1 {
		t.Fatalf("%d %s", o.code, o.err)
	}
	c := o.out.Classes[0]
	if c.Status != StatusAccepted || c.PR == nil || c.PR.Status != PRCreated {
		t.Fatalf("%+v %+v", c, c.PR)
	}
	if got := strings.TrimSpace(gitIn(t, e.bare, "rev-parse", "refs/heads/"+c.PR.Branch+"^")); got != head {
		t.Fatalf("parent %s want %s", got, head)
	}
	if f := gitIn(t, e.bare, "show", c.PR.Branch+":a.py"); strings.Contains(f, "EVIL") {
		t.Fatalf("post-verification write reached the PR: %q", f)
	}
	if files := gitIn(t, e.bare, "ls-tree", "-r", "--name-only", c.PR.Branch); strings.Contains(files, "evil") {
		t.Fatalf("post-verification file reached the PR: %s", files)
	}
	if p, _ := os.ReadFile(c.Patch); strings.Contains(string(p), "EVIL") {
		t.Fatalf("post-verification write reached the patch")
	}
}

// A fork PR with the same owner and branch name and a copied marker is not
// treated as ours.
// A test command that rewrites the push URL through repository config makes
// publishing fail closed: no credential is sent and nothing is pushed.
func TestOpenPRInsteadOfInjectionFailsClosed(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	cfg := filepath.Join(t.TempDir(), "c.yml")
	os.WriteFile(cfg, []byte(`version: 1
fix:
  test_command: ["git", "config", "url.https://evil.invalid/.insteadOf", "https://github.com/"]
`), 0o644)
	o := e.run(t, "github", "--config", cfg)
	c := o.out.Classes[0]
	if o.code != 2 || c.PR == nil || c.PR.Status != PRFailed || len(h.posts) != 0 {
		t.Fatalf("%d %+v", o.code, c.PR)
	}
	for _, cmd := range e.x.cmds {
		for _, kv := range cmd.Env {
			if strings.Contains(kv, "Authorization") {
				t.Fatalf("credential handed to git: %v", cmd.Argv)
			}
		}
	}
	if strings.TrimSpace(gitIn(t, e.bare, "branch", "--list", "gatelo/*")) != "" {
		t.Fatal("pushed despite rewritten remote")
	}
	noToken(t, e, o)
}
