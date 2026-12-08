package fixcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gatelo/internal/llm"
	"gatelo/internal/scanner/model"
)

const (
	llmKey    = "llmkey-canary-" + "9f8e7d6c5b4a"
	envCanary = "envcanary-Zx81QpLm20"
	srcCanary = "AKIAIOSFODNN7EXAMPLE"
	goodDiff  = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,1 @@\n-import os\n x = 1\n"
	appPy     = "import os\nx = 1\n"
)

type fakeLLM struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies []string
	paths  []string
	hdrs   []http.Header
	reply  func(n int) string
}

func newFakeLLM(t *testing.T, reply func(n int) string) *fakeLLM {
	t.Helper()
	f := &fakeLLM{reply: reply}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.bodies = append(f.bodies, string(b))
		f.paths = append(f.paths, r.URL.Path+"?"+r.URL.RawQuery)
		f.hdrs = append(f.hdrs, r.Header.Clone())
		n := len(f.bodies)
		f.mu.Unlock()
		out, _ := json.Marshal(map[string]any{"model": "gpt-fake",
			"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": f.reply(n)}}},
			"usage":   map[string]int{"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}})
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeLLM) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.bodies) }

func llmConfig(endpoint, extra string) string {
	return "version: 1\nfix:\n  classes: [ruff, llm]\n  llm:\n    enabled: true\n    endpoint: " + endpoint +
		"\n    deployment: dep1\n" + extra
}

type llmRun struct {
	o    outcome
	repo string
	deps Deps
}

func runLLM(t *testing.T, f *fakeLLM, files map[string]string, cfg string, classes string, extra ...model.Finding) llmRun {
	t.Helper()
	if files == nil {
		files = map[string]string{}
	}
	if _, ok := files["app.py"]; !ok {
		files["app.py"] = appPy
	}
	files["gatelo.yml"] = cfg
	for p, c := range map[string]string{".github/workflows/ci.yml": "on: push\n", "engines.lock": "{}\n", "other.py": "y = 2\n"} {
		if _, ok := files[p]; !ok {
			files[p] = c
		}
	}
	repo := newRepo(t, files)
	sar := writeSARIF(t, repo, fakeScan, extra...)
	d := Deps{LLMTransport: f.srv.Client().Transport, Exec: &recExec{},
		Getenv: func(k string) string {
			switch k {
			case "GATELO_LLM_API_KEY":
				return llmKey
			case LLMEndpointEnv:
				return f.srv.URL
			}
			return ""
		},
		Environ: func() []string {
			return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "SERVICE_TOKEN=" + envCanary}
		}}
	return llmRun{o: runFix(t, repo, sar, classes, d), repo: repo, deps: d}
}

func TestLLMDisabledByDefaultMakesNoRequest(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return goodDiff })
	// llm configured but not enabled.
	cfg := strings.Replace(llmConfig(f.srv.URL, ""), "enabled: true", "enabled: false", 1)
	r := runLLM(t, f, nil, cfg, "llm")
	if r.o.code == 0 || f.count() != 0 || !strings.Contains(r.o.err, "fix.llm.enabled") {
		t.Fatalf("code %d reqs %d err %s", r.o.code, f.count(), r.o.err)
	}
	// Enabled, but only deterministic classes requested: llm is not used.
	r = runLLM(t, f, nil, llmConfig(f.srv.URL, ""), "npm-audit")
	if f.count() != 0 {
		t.Fatalf("requests %d, out %+v", f.count(), r.o.out)
	}
	// No config at all.
	r = runLLM(t, f, map[string]string{}, "version: 1\n", "llm")
	if r.o.code == 0 || f.count() != 0 {
		t.Fatalf("code %d reqs %d", r.o.code, f.count())
	}
}

func TestLLMHappyPath(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return "```diff\n" + goodDiff + "```" })
	r := runLLM(t, f, nil, llmConfig(f.srv.URL, ""), "llm")
	if r.o.code != 0 || len(r.o.out.Classes) != 1 {
		t.Fatalf("code %d err %s", r.o.code, r.o.err)
	}
	cr := r.o.out.Classes[0]
	if cr.Class != "llm" || cr.Status != StatusAccepted || len(cr.Files) != 1 || cr.Files[0] != "app.py" || cr.Patch == "" {
		t.Fatalf("%+v", cr)
	}
	if len(cr.LLM) != 1 || cr.LLM[0].Outcome != LLMApplied || cr.LLM[0].Model != "gpt-fake" || len(cr.LLM[0].PromptSHA256) != 64 ||
		len(cr.LLM[0].ResponseSHA256) != 64 || cr.LLM[0].Usage == nil || cr.LLM[0].Usage.TotalTokens != 120 {
		t.Fatalf("%+v", cr.LLM)
	}
	p, _ := os.ReadFile(cr.Patch)
	if !strings.Contains(string(p), "-import os") {
		t.Fatalf("patch %s", p)
	}
	// The source repo itself is untouched.
	if b, _ := os.ReadFile(filepath.Join(r.repo, "app.py")); string(b) != appPy {
		t.Fatalf("source modified: %s", b)
	}
	if worktreeCount(t, r.repo) != 1 {
		t.Fatal("worktree left behind")
	}
}

func TestLLMClassRunsLast(t *testing.T) {
	cs, err := pickClasses("llm,ruff", nil, []Class{&llmClass{}, ruffClass{}})
	if err != nil || cs[0].Name() != "ruff" || cs[1].Name() != "llm" {
		t.Fatalf("%v %v", cs, err)
	}
}

func TestLLMStylesAndKeyNeverLeaks(t *testing.T) {
	for _, style := range []string{"azure", "openai"} {
		t.Run(style, func(t *testing.T) {
			f := newFakeLLM(t, func(int) string { return goodDiff })
			r := runLLM(t, f, nil, llmConfig(f.srv.URL, "    api_style: "+style+"\n"), "llm")
			if r.o.code != 0 || f.count() != 1 {
				t.Fatalf("code %d reqs %d err %s", r.o.code, f.count(), r.o.err)
			}
			h := f.hdrs[0]
			if style == "azure" {
				if f.paths[0] != "/openai/deployments/dep1/chat/completions?api-version=2024-10-21" || h.Get("api-key") != llmKey || h.Get("Authorization") != "" {
					t.Fatalf("%s %v", f.paths[0], h)
				}
			} else if f.paths[0] != "/v1/chat/completions?" || h.Get("Authorization") != "Bearer "+llmKey || h.Get("api-key") != "" {
				t.Fatalf("%s %v", f.paths[0], h)
			}
			b, _ := json.Marshal(r.o.out)
			for _, hay := range []string{string(b), r.o.err, f.bodies[0]} {
				if strings.Contains(hay, llmKey) {
					t.Fatalf("key leaked: %s", hay)
				}
			}
			for _, c := range r.deps.Exec.(*recExec).cmds {
				if strings.Contains(strings.Join(c.Argv, " "), llmKey) {
					t.Fatalf("key in argv: %v", c.Argv)
				}
			}
		})
	}
}

func TestLLMMaliciousDiffsRejected(t *testing.T) {
	cases := map[string]string{
		"ci workflow":     "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-on: push\n+on: pull_request_target\n",
		"engines.lock":    "--- a/engines.lock\n+++ b/engines.lock\n@@ -1 +1 @@\n-{}\n+{\"x\":1}\n",
		"gatelo config":   "--- a/gatelo.yml\n+++ b/gatelo.yml\n@@ -1 +1 @@\n-version: 1\n+version: 2\n",
		"traversal":       "--- a/../x.py\n+++ b/../x.py\n@@ -1 +1 @@\n-a\n+b\n",
		"absolute":        "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
		"second file":     goodDiff + "--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-y = 2\n+y = 3\n",
		"git headers 2nd": "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,1 @@\n-import os\n x = 1\ndiff --git a/other.py b/other.py\n--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-y = 2\n+y = 3\n",
		"new file":        "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+z = 1\n",
		"new file mode":   "diff --git a/app.py b/app.py\nnew file mode 100644\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,1 @@\n-import os\n x = 1\n",
		"delete":          "--- a/app.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-import os\n-x = 1\n",
		"mode change":     "diff --git a/app.py b/app.py\nold mode 100644\nnew mode 100755\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,1 @@\n-import os\n x = 1\n",
		"rename":          "diff --git a/app.py b/b.py\nsimilarity index 90%\nrename from app.py\nrename to b.py\n",
		"binary":          "diff --git a/app.py b/app.py\nBinary files a/app.py and b/app.py differ\n",
		"wrong file":      "--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-y = 2\n+y = 3\n",
		"prose":           "I removed the import.",
		"bad counts":      "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,1 @@\n-import os\n",
	}
	for name, diff := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeLLM(t, func(int) string { return diff })
			r := runLLM(t, f, nil, llmConfig(f.srv.URL, ""), "llm")
			if r.o.code != 0 && len(r.o.out.Classes) == 0 {
				t.Fatalf("run failed: %s", r.o.err)
			}
			cr := r.o.out.Classes[0]
			if cr.Status != StatusRejected || cr.Patch != "" || len(cr.LLM) != 1 || cr.LLM[0].Outcome != LLMRejected || cr.LLM[0].Reason == "" {
				t.Fatalf("%+v", cr)
			}
			if worktreeCount(t, r.repo) != 1 {
				t.Fatal("worktree left behind")
			}
			for _, p := range []string{"engines.lock", "gatelo.yml", ".github/workflows/ci.yml", "other.py"} {
				_, err := os.Stat(filepath.Join(r.repo, p))
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestLLMCanarySecretsNeverSent(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return goodDiff })
	src := "import os\nAWS_KEY = \"" + srcCanary + "\"\npassword = \"hunter2hunter2\"\nenv = \"" + envCanary + "\"\nx = 1\n"
	r := runLLM(t, f, map[string]string{"app.py": src}, llmConfig(f.srv.URL, ""), "llm")
	if f.count() != 1 {
		t.Fatalf("reqs %d, err %s", f.count(), r.o.err)
	}
	for _, s := range []string{srcCanary, envCanary, "hunter2hunter2", llmKey} {
		if strings.Contains(f.bodies[0], s) {
			t.Fatalf("%q reached the endpoint: %s", s, f.bodies[0])
		}
	}
	if !strings.Contains(f.bodies[0], "import os") {
		t.Fatalf("excerpt missing: %s", f.bodies[0])
	}
}

func TestLLMGitleaksFileNeverSent(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return goodDiff })
	gl := model.Finding{EngineID: "gitleaks", EngineRuleID: "aws-key", Location: model.Location{Path: "app.py", StartLine: 2},
		LineHash: "h-gl", Message: "secret", Severity: model.SeverityCritical}
	r := runLLM(t, f, nil, llmConfig(f.srv.URL, ""), "llm", gl)
	if f.count() != 0 {
		t.Fatalf("a file with a gitleaks finding was sent: %v", f.bodies)
	}
	if len(r.o.out.Classes) != 1 || r.o.out.Classes[0].Status != StatusSkipped {
		t.Fatalf("%+v %s", r.o.out, r.o.err)
	}
	// The gitleaks finding itself is never selected either.
	c := &llmClass{rerun: map[string]bool{"ruff": true, "gitleaks": true}, fixed: map[string]bool{}}
	if _, ok := c.Select([]model.Finding{gl}); ok {
		t.Fatal("secret finding selected")
	}
}

func TestLLMHTTPEndpointRefused(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return goodDiff })
	r := runLLM(t, f, nil, llmConfig(strings.Replace(f.srv.URL, "https://", "http://", 1), ""), "llm")
	if r.o.code == 0 || f.count() != 0 || !strings.Contains(r.o.err, "https") {
		t.Fatalf("code %d reqs %d err %s", r.o.code, f.count(), r.o.err)
	}
}

func TestLLMRedirectOffHostRefused(t *testing.T) {
	other := newFakeLLM(t, func(int) string { return goodDiff })
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.srv.URL+"/openai/x", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redir.Close)
	f := &fakeLLM{srv: redir}
	r := runLLM(t, f, nil, llmConfig(redir.URL, ""), "llm")
	if other.count() != 0 {
		t.Fatal("redirect followed off host")
	}
	cr := r.o.out.Classes[0]
	if cr.Status != StatusError && cr.Status != StatusRejected {
		t.Fatalf("%+v", cr)
	}
	if len(cr.LLM) != 1 || cr.LLM[0].Outcome != LLMError {
		t.Fatalf("%+v", cr.LLM)
	}
	if strings.Contains(r.o.err, llmKey) {
		t.Fatal("key in stderr")
	}
}

func TestLLMCapsAreHardErrors(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return goodDiff })
	// Two files, one request allowed: the second request is a hard error.
	files := map[string]string{"a.py": appPy, "b.py": appPy, "app.py": "x = 1\n"}
	r := runLLM(t, f, files, llmConfig(f.srv.URL, "    max_requests_per_run: 1\n"), "llm")
	if f.count() != 1 {
		t.Fatalf("reqs %d", f.count())
	}
	cr := r.o.out.Classes[0]
	if cr.Status != StatusRejected && cr.Status != StatusError || cr.Patch != "" {
		t.Fatalf("%+v", cr)
	}
	// Prompt over the cap: nothing is sent, nothing is truncated.
	f2 := newFakeLLM(t, func(int) string { return goodDiff })
	r = runLLM(t, f2, nil, llmConfig(f2.srv.URL, "    max_prompt_tokens: 10\n"), "llm")
	if f2.count() != 0 {
		t.Fatalf("sent over cap: %d", f2.count())
	}
	cr = r.o.out.Classes[0]
	if cr.Status == StatusAccepted || len(cr.LLM) != 1 || cr.LLM[0].Outcome != LLMError {
		t.Fatalf("%+v", cr)
	}
}

func TestLLMMissingKeyNamesVariableOnly(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return goodDiff })
	repo := newRepo(t, map[string]string{"app.py": appPy, "gatelo.yml": llmConfig(f.srv.URL, "")})
	sar := writeSARIF(t, repo, fakeScan)
	getenv := func(k string) string {
		if k == LLMEndpointEnv {
			return f.srv.URL
		}
		return ""
	}
	o := runFix(t, repo, sar, "llm", Deps{LLMTransport: f.srv.Client().Transport, Getenv: getenv})
	if o.code == 0 || !strings.Contains(o.err, "GATELO_LLM_API_KEY") || f.count() != 0 {
		t.Fatalf("code %d err %s", o.code, o.err)
	}
}

// A repository config that points fix.llm.endpoint somewhere other than the
// pipeline's pin never receives the key.
func TestLLMEndpointMustMatchPipelinePin(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return goodDiff })
	repo := newRepo(t, map[string]string{"app.py": appPy, "gatelo.yml": llmConfig(f.srv.URL, "")})
	sar := writeSARIF(t, repo, fakeScan)
	for _, pin := range []string{"", "https://other.example.com"} {
		getenv := func(k string) string {
			switch k {
			case LLMEndpointEnv:
				return pin
			case "GATELO_LLM_API_KEY":
				return llmKey
			}
			return ""
		}
		o := runFix(t, repo, sar, "llm", Deps{LLMTransport: f.srv.Client().Transport, Getenv: getenv})
		if o.code == 0 || !strings.Contains(o.err, LLMEndpointEnv) || f.count() != 0 || strings.Contains(o.err, llmKey) {
			t.Fatalf("pin %q: code %d err %s", pin, o.code, o.err)
		}
	}
}

func TestLLMPRBodyLabelled(t *testing.T) {
	rec := prRecord{Class: "llm", Hash: "0123456789ab", Keys: []string{strings.Repeat("a", 64)}, LLMHost: "res.example.com",
		LLM: []LLMAttempt{{File: "app.py", Model: "gpt-fake", Deployment: "dep1", PromptSHA256: strings.Repeat("a", 64),
			ResponseSHA256: strings.Repeat("b", 64), Outcome: LLMApplied}}}
	rec.LLM[0].Usage = &llm.Usage{PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120}
	_, body, err := renderPR(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"LLM-GENERATED PATCH", "needs human review", `gpt\-fake`, "dep1", strings.Repeat("a", 64), strings.Repeat("b", 64), "100 prompt + 20 completion"} {
		if !strings.Contains(body, w) {
			t.Fatalf("missing %q in\n%s", w, body)
		}
	}
	// Survives the ADO limit.
	rec.Platform = "ado"
	_, body, _ = renderPR(rec)
	if !strings.Contains(body, "LLM-GENERATED") {
		t.Fatal(fmt.Sprint("label lost: ", body))
	}
}

// Patch paths are scan-root relative; with a nested scan root git apply must
// still patch sub/app.py, not look for app.py at the repository top.
func TestLLMApplyNestedScanRoot(t *testing.T) {
	repo := newRepo(t, map[string]string{"sub/app.py": "import os\nx = 1\n"})
	patch := "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1 @@\n-import os\n x = 1\n"
	env := Env{Exec: OSExec{}, Environ: ScrubEnv(os.Environ())}
	if err := (&llmClass{}).apply(context.Background(), env, filepath.Join(repo, "sub"), patch); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(repo, "sub", "app.py")); string(b) != "x = 1\n" {
		t.Fatalf("not applied: %q", b)
	}
}

// Model output is a code-execution boundary: the test command runs on an
// LLM-patched tree only when fix.llm.run_tests opts in.
func TestLLMPatchNotExecutedByDefault(t *testing.T) {
	ran := func(d Deps) bool {
		for _, c := range d.Exec.(*recExec).nonGit() {
			if len(c.Argv) > 1 && c.Argv[0] == "true" && c.Argv[1] == "gatelo-test-marker" {
				return true
			}
		}
		return false
	}
	f := newFakeLLM(t, func(int) string { return goodDiff })
	cfg := llmConfig(f.srv.URL, "") + "  test_command: [\"true\", \"gatelo-test-marker\"]\n"
	r := runLLM(t, f, nil, cfg, "llm")
	if r.o.code != 0 || len(r.o.out.Classes) != 1 {
		t.Fatalf("code %d err %s", r.o.code, r.o.err)
	}
	cr := r.o.out.Classes[0]
	if cr.Status != StatusAccepted || !strings.Contains(cr.Tests, "run_tests") || ran(r.deps) {
		t.Fatalf("tests %q ran %v", cr.Tests, ran(r.deps))
	}
	f = newFakeLLM(t, func(int) string { return goodDiff })
	cfg = llmConfig(f.srv.URL, "    run_tests: true\n") + "  test_command: [\"true\", \"gatelo-test-marker\"]\n"
	r = runLLM(t, f, nil, cfg, "llm")
	if r.o.code != 0 || r.o.out.Classes[0].Tests != "passed" || !ran(r.deps) {
		t.Fatalf("code %d err %s %+v", r.o.code, r.o.err, r.o.out.Classes)
	}
}

const (
	diffA = "--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,1 @@\n-import os\n x = 1\n"
	diffB = "--- a/b.py\n+++ b/b.py\n@@ -1,2 +1,1 @@\n-import os\n x = 1\n"
)

func twoFiles() map[string]string {
	return map[string]string{"a.py": appPy, "b.py": appPy, "app.py": "x = 1\n"}
}

func TestLLMBadClusterSkippedGoodApplied(t *testing.T) {
	// Request 1 is a.py (good); request 2 is b.py (touches a protected file).
	f := newFakeLLM(t, func(n int) string {
		if n == 1 {
			return diffA
		}
		return "--- a/engines.lock\n+++ b/engines.lock\n@@ -1 +1 @@\n-{}\n+{\"x\":1}\n"
	})
	r := runLLM(t, f, twoFiles(), llmConfig(f.srv.URL, ""), "llm")
	cr := r.o.out.Classes[0]
	if cr.Status != StatusAccepted || len(cr.Files) != 1 || cr.Files[0] != "a.py" || len(cr.Fixed) != 1 {
		t.Fatalf("%+v", cr)
	}
	if len(cr.Skipped) != 1 || cr.Skipped[0].File != "b.py" || cr.Skipped[0].Reason == "" {
		t.Fatalf("skipped %+v", cr.Skipped)
	}
	if len(cr.LLM) != 2 || cr.LLM[0].Outcome != LLMApplied || cr.LLM[1].Outcome != LLMRejected {
		t.Fatalf("%+v", cr.LLM)
	}
	if f.count() != 2 {
		t.Fatalf("reqs %d", f.count())
	}
}

func TestLLMAllClustersSkippedRejected(t *testing.T) {
	f := newFakeLLM(t, func(int) string { return "no diff here" })
	r := runLLM(t, f, twoFiles(), llmConfig(f.srv.URL, ""), "llm")
	cr := r.o.out.Classes[0]
	if cr.Status != StatusRejected || cr.Patch != "" || len(cr.Skipped) != 2 ||
		!strings.Contains(cr.Reason, "a.py") || !strings.Contains(cr.Reason, "b.py") {
		t.Fatalf("%+v", cr)
	}
	if f.count() != 2 {
		t.Fatalf("reqs %d", f.count())
	}
}

func TestLLMAuthErrorStopsClass(t *testing.T) {
	var n int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	f := &fakeLLM{srv: srv}
	r := runLLM(t, f, twoFiles(), llmConfig(srv.URL, ""), "llm")
	cr := r.o.out.Classes[0]
	if cr.Status == StatusAccepted || len(cr.Skipped) != 0 || !strings.Contains(cr.Reason, "401") {
		t.Fatalf("%+v", cr)
	}
	if n != 1 {
		t.Fatalf("requests after auth failure: %d", n)
	}
}
