package reportcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gatelo/internal/tracker"
)

var update = flag.Bool("update", false, "rewrite golden files")

const sarifDoc = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ruff","rules":[]}},"results":[
{"ruleId":"F401","level":"error","message":{"text":"unused"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":1}}}]},
{"ruleId":"E501","level":"warning","message":{"text":"long"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.py"},"region":{"startLine":2}}}]},
{"ruleId":"W291","level":"note","message":{"text":"space"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"c.py"},"region":{"startLine":3}}}]}
]}]}`

func write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func cfgFile(t *testing.T, tracker string) string {
	return write(t, "gatelo.yml", "version: 1\ntracker:\n"+tracker)
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

type call struct{ op, id, key, title, body string }

type fake struct {
	items   []tracker.Item
	calls   []call
	failKey map[string]bool
	n       int
}

func (f *fake) List(context.Context) ([]tracker.Item, error) { return f.items, nil }
func (f *fake) Create(_ context.Context, key, title, body string) (string, error) {
	if f.failKey[key] {
		return "", errors.New("boom")
	}
	f.n++
	id := "new" + string(rune('0'+f.n))
	f.calls = append(f.calls, call{"create", id, key, title, body})
	return id, nil
}
func (f *fake) Update(_ context.Context, id, title, body string) error {
	f.calls = append(f.calls, call{"update", id, "", title, body})
	return nil
}
func (f *fake) Reopen(_ context.Context, id, title, body string) error {
	f.calls = append(f.calls, call{"reopen", id, "", title, body})
	return nil
}

func (f *fake) Close(_ context.Context, id, title, body string) error {
	if f.failKey["close:"+id] {
		return errors.New("boom")
	}
	f.calls = append(f.calls, call{"close", id, "", title, body})
	return nil
}

func factoryOf(f *fake, got *BackendParams) Factory {
	return func(p BackendParams) (tracker.Backend, error) {
		if got != nil {
			*got = p
		}
		return f, nil
	}
}

func run(t *testing.T, args []string, e map[string]string, f Factory) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	if f == nil {
		f = func(BackendParams) (tracker.Backend, error) { t.Fatal("factory must not be called"); return nil, nil }
	}
	code := RunWith(args, &out, &errb, env(e), f)
	return code, out.String(), errb.String()
}

const enabledGH = "  enabled: true\n  kind: github\n"

var ghEnv = map[string]string{"GITHUB_REF_NAME": "main", "GITHUB_TOKEN": "tok-secret-123", "GITHUB_REPOSITORY": "o/r"}

func TestPRRefusal(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	c := cfgFile(t, enabledGH)
	for name, e := range map[string]map[string]string{
		"github pr":        {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF_NAME": "main"},
		"github pr target": {"GITHUB_EVENT_NAME": "pull_request_target", "GITHUB_REF_NAME": "main"},
		"ado pr":           {"BUILD_REASON": "PullRequest", "BUILD_SOURCEBRANCH": "refs/heads/main"},
	} {
		code, out, errs := run(t, []string{"--sarif", s, "--config", c, "--dry-run"}, e, nil)
		if code != 2 || out != "" || !strings.Contains(errs, "pull request") {
			t.Errorf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
	}
}

func TestBranchNotAllowed(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	c := cfgFile(t, enabledGH)
	code, _, errs := run(t, []string{"--sarif", s, "--config", c, "--dry-run"}, map[string]string{"GITHUB_REF_NAME": "feature"}, nil)
	if code != 2 || !strings.Contains(errs, `"feature"`) {
		t.Errorf("code=%d err=%q", code, errs)
	}
	code, _, errs = run(t, []string{"--sarif", s, "--config", c, "--dry-run"}, map[string]string{"BUILD_SOURCEBRANCH": "refs/heads/dev"}, nil)
	if code != 2 || !strings.Contains(errs, `"dev"`) {
		t.Errorf("ado: code=%d err=%q", code, errs)
	}
	// Unknown branch: refused when live, allowed for a dry run.
	code, _, errs = run(t, []string{"--sarif", s, "--config", c}, ghEnvWithout("GITHUB_REF_NAME"), nil)
	if code != 2 || !strings.Contains(errs, "current branch") {
		t.Errorf("unknown live: code=%d err=%q", code, errs)
	}
	code, _, _ = run(t, []string{"--sarif", s, "--config", c, "--dry-run"}, map[string]string{}, nil)
	if code != 0 {
		t.Errorf("unknown dry: code=%d", code)
	}
}

func ghEnvWithout(k string) map[string]string {
	m := map[string]string{}
	for a, b := range ghEnv {
		if a != k {
			m[a] = b
		}
	}
	return m
}

func TestDryRunGolden(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	// tracker.enabled false is a dry run even without --dry-run, and needs no token.
	c := cfgFile(t, "  kind: github\n  max_new_per_run: 2\n")
	code, out, errs := run(t, []string{"--sarif", s, "--config", c}, map[string]string{"GITHUB_REF_NAME": "main"}, nil)
	if code != 0 {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	golden := filepath.Join("testdata", "dryrun.json")
	out = placeholderKeys(t, out)
	if *update {
		if err := os.WriteFile(golden, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("dry-run output differs from %s (run with -update):\n%s", golden, out)
	}
	var v struct {
		DryRun bool `json:"dry_run"`
		Groups int  `json:"groups"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || !v.DryRun || v.Groups != 3 {
		t.Errorf("bad summary: %+v %v", v, err)
	}
}

// placeholderKeys swaps each 64-hex tracker key for an ordinal placeholder, so
// the golden file holds no high-entropy "key" values that secret scanners
// (gatelo's own dogfood gate included) report. Key derivation is covered by
// the tracker key tests; here every "key" must still be 64 lowercase hex.
func placeholderKeys(t *testing.T, out string) string {
	t.Helper()
	if bad := regexp.MustCompile(`"key": "(?:[^"]{0,63}|[^"]{65,})"`).FindString(out); bad != "" {
		t.Fatalf("tracker key not 64 characters: %s", bad)
	}
	keys := regexp.MustCompile(`"key": "([0-9a-f]{64})"`).FindAllStringSubmatch(out, -1)
	if len(keys) == 0 {
		t.Fatal("no tracker keys in dry-run output")
	}
	seen := map[string]bool{}
	n := 0
	for _, k := range keys {
		if !seen[k[1]] {
			seen[k[1]] = true
			n++
			out = strings.ReplaceAll(out, k[1], fmt.Sprintf("KEY-%d", n))
		}
	}
	return out
}

func TestMissingEnv(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	cases := []struct {
		kind, cfg string
		env       map[string]string
		want      string
	}{
		{"github", enabledGH, map[string]string{"GITHUB_REF_NAME": "main", "GITHUB_REPOSITORY": "o/r"}, "GITHUB_TOKEN"},
		{"github", enabledGH, map[string]string{"GITHUB_REF_NAME": "main", "GITHUB_TOKEN": "tok-secret-123"}, "GITHUB_REPOSITORY"},
		{"ado", "  enabled: true\n  kind: ado\n", map[string]string{"GITHUB_REF_NAME": "main"}, "SYSTEM_ACCESSTOKEN"},
		{"ado", "  enabled: true\n  kind: ado\n", map[string]string{"GITHUB_REF_NAME": "main", "SYSTEM_ACCESSTOKEN": "tok-secret-123", "SYSTEM_COLLECTIONURI": "https://dev.azure.com/o", "SYSTEM_TEAMPROJECT": "p"}, "GATELO_ADO_BOT_IDENTITY"},
	}
	for _, c := range cases {
		code, out, errs := run(t, []string{"--sarif", s, "--config", cfgFile(t, c.cfg), "--tracker", c.kind}, c.env, nil)
		if code != 2 || !strings.Contains(errs, c.want) || strings.Contains(errs+out, "tok-secret-123") {
			t.Errorf("%s: code=%d err=%q", c.want, code, errs)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	groups := groupsOf(t, s)
	// Existing: groups[0] open with a different count (update), groups[1] closed
	// (reopen), groups[2] absent (create, capped to 1), plus a closed summary.
	f := &fake{items: []tracker.Item{
		{ID: "11", Key: groups[0].Key, State: "open", CreatedByBot: true, Count: 99},
		{ID: "12", Key: groups[1].Key, State: "closed", CreatedByBot: true},
		{ID: "13", Key: tracker.SummaryKey, State: "open", CreatedByBot: true, Count: 1},
	}}
	// max_new 0 forces the absent group into the summary.
	c := cfgFile(t, enabledGH)
	var got BackendParams
	code, out, errs := run(t, []string{"--sarif", s, "--config", c, "--max-new", "0", "--tracker", "github"}, ghEnv, factoryOf(f, &got))
	if code != 0 {
		t.Fatalf("code=%d err=%q out=%s", code, errs, out)
	}
	if got.Token != "tok-secret-123" || got.Owner != "o" || got.Repo != "r" || got.MaxCalls <= 0 {
		t.Errorf("params: %+v", got)
	}
	ops := map[string]string{}
	for _, c := range f.calls {
		ops[c.op] += c.id + ","
		if !strings.Contains(c.body, "gatelo-key:") {
			t.Errorf("body lacks marker: %q", c.body)
		}
	}
	if !strings.Contains(ops["reopen"], "12") || !strings.Contains(ops["update"], "11") || !strings.Contains(ops["update"], "13") {
		t.Errorf("ops: %v", ops)
	}
	var r struct {
		Applied []applied `json:"applied"`
		Failed  []failed  `json:"failed"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || len(r.Failed) != 0 || len(r.Applied) != 3 {
		t.Errorf("out: %s %v", out, err)
	}
	if strings.Contains(out+errs, "tok-secret-123") {
		t.Error("token leaked")
	}
	var sum call
	for _, c := range f.calls {
		if c.id == "13" {
			sum = c
		}
	}
	if !strings.Contains(sum.title, "1 more finding groups not filed") || !strings.Contains(sum.body, tracker.SummaryKey) {
		t.Errorf("summary: %+v", sum)
	}

	// No existing summary: created with SummaryKey. Create path for the rest.
	f2 := &fake{}
	code, _, errs = run(t, []string{"--sarif", s, "--config", c, "--max-new", "2"}, ghEnv, factoryOf(f2, nil))
	if code != 0 {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	creates, sumCreated := 0, false
	for _, c := range f2.calls {
		if c.op == "create" {
			creates++
			sumCreated = sumCreated || c.key == tracker.SummaryKey
		}
	}
	if creates != 3 || !sumCreated {
		t.Errorf("creates=%d summary=%v calls=%+v", creates, sumCreated, f2.calls)
	}
}

func groupsOf(t *testing.T, sarifPath string) []tracker.Group {
	t.Helper()
	in, err := readSARIF(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	g := tracker.GroupFindings(in.findings, "root_cause", nil)
	// Plan orders by severity; the test needs that order for existing items.
	for i := 0; i < len(g); i++ {
		for j := i + 1; j < len(g); j++ {
			if g[j].Severity.Rank() > g[i].Severity.Rank() {
				g[i], g[j] = g[j], g[i]
			}
		}
	}
	return g
}

func TestPartialFailure(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	g := groupsOf(t, s)
	f := &fake{failKey: map[string]bool{g[0].Key: true}}
	code, out, errs := run(t, []string{"--sarif", s, "--config", cfgFile(t, enabledGH)}, ghEnv, factoryOf(f, nil))
	if code != 2 {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	var r struct {
		Applied []applied `json:"applied"`
		Failed  []failed  `json:"failed"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Applied) != 2 || len(r.Failed) != 1 || r.Failed[0].Key != g[0].Key || r.Failed[0].Error != "boom" {
		t.Errorf("out: %s", out)
	}
}

func TestSARIFParseError(t *testing.T) {
	s := write(t, "bad.sarif", "{not json")
	code, out, errs := run(t, []string{"--sarif", s, "--dry-run"}, map[string]string{"GITHUB_REF_NAME": "main"}, nil)
	if code != 2 || out != "" || !strings.Contains(errs, "SARIF") {
		t.Errorf("code=%d out=%q err=%q", code, out, errs)
	}
	code, _, errs = run(t, []string{"--sarif", filepath.Join(t.TempDir(), "missing.sarif"), "--dry-run"}, nil, nil)
	if code != 2 || !strings.Contains(errs, "SARIF") {
		t.Errorf("missing: code=%d err=%q", code, errs)
	}
}

func TestFlagErrors(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	for _, args := range [][]string{
		{},
		{"--sarif", s, "--max-new", "10001", "--dry-run"},
		{"--sarif", s, "--max-new", "-1", "--dry-run"},
		{"--sarif", s, "--tracker", "gitlab"},
		{"--sarif", s, "extra"},
	} {
		if code, _, _ := run(t, args, nil, nil); code != 2 {
			t.Errorf("%v: code=%d", args, code)
		}
	}
}

func TestExcludeEngines(t *testing.T) {
	s := write(t, "a.sarif", sarifDoc)
	c := cfgFile(t, "  exclude_engines: [ruff]\n")
	code, out, _ := run(t, []string{"--sarif", s, "--config", c, "--dry-run"}, map[string]string{"GITHUB_REF_NAME": "main"}, nil)
	if code != 0 || !strings.Contains(out, `"groups": 0`) {
		t.Errorf("code=%d out=%s", code, out)
	}
}
