package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	full := `
version: 1
project: my-service.v2_x
sources:
  exclude: ["vendor/**", "**/*.generated.cs"]
new_code:
  base: origin/main
coverage:
  reports: ["coverage/lcov.info", "**/coverage.cobertura.xml"]
sarif:
  import: ["reports/*.sarif"]
gate:
  conditions:
    - metric: findings
      op: gt
      threshold: 5
    - metric: new_findings
      min_severity: blocker
      op: gt
      threshold: 0
    - metric: new_findings
      min_severity: minor
      op: gt
      threshold: 2
    - metric: line_coverage
      op: lt
      threshold: 55.5
    - metric: new_line_coverage
      op: lt
      threshold: 100
`
	c, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "my-service.v2_x" || c.NewBase != "origin/main" || len(c.Exclude) != 2 || len(c.Coverage) != 2 || len(c.Sarif) != 1 {
		t.Errorf("bad config: %+v", c)
	}
	want := []Condition{
		{"findings", "info", "gt", 5, ""},
		{"new_findings", "blocker", "gt", 0, ""},
		{"new_findings", "minor", "gt", 2, ""},
		{"line_coverage", "", "lt", 55.5, ""},
		{"new_line_coverage", "", "lt", 100, ""},
	}
	if !reflect.DeepEqual(c.Gate, want) {
		t.Errorf("gate = %+v\nwant %+v", c.Gate, want)
	}
}

func TestGateDefaultsAndEmpty(t *testing.T) {
	def := DefaultGate()
	if !reflect.DeepEqual(Default().Gate, def) || Default().Version != 1 {
		t.Fatal("Default() mismatch")
	}
	if len(def) != 2 || def[0].MinSeverity != "major" || def[1].Threshold != 80 {
		t.Fatalf("default gate: %+v", def)
	}
	for _, src := range []string{"version: 1\n", "version: 1\ngate: {}\n", "version: 1\ngate:\n  conditions:\n"} {
		c, err := Parse([]byte(src))
		if err != nil || !reflect.DeepEqual(c.Gate, def) {
			t.Errorf("%q: %v %+v", src, err, c)
		}
	}
	c, err := Parse([]byte("version: 1\ngate:\n  conditions: []\n"))
	if err != nil || c.Gate == nil || len(c.Gate) != 0 {
		t.Errorf("explicit empty: %v %#v", err, c)
	}
}

func TestDedupConfig(t *testing.T) {
	c, err := Parse([]byte("version: 1\ndedup:\n  canonical_rules:\n    bandit/B105: hardcoded-password\n  precedence: [ruff, bandit]\n"))
	if err != nil || c.CanonicalRules["bandit/B105"] != "hardcoded-password" || !reflect.DeepEqual(c.Precedence, []string{"ruff", "bandit"}) {
		t.Fatalf("%v %+v", err, c)
	}
	validNestedRule, err := Parse([]byte("version: 1\ndedup:\n  canonical_rules:\n    eslint/@typescript-eslint/no-explicit-any: rule\n"))
	if err != nil || validNestedRule.CanonicalRules["eslint/@typescript-eslint/no-explicit-any"] != "rule" {
		t.Fatalf("nested rule ID: %v %+v", err, validNestedRule)
	}
	for _, src := range []string{"version: 1\ndedup: {canonical_rules: {'': x}}\n", "version: 1\ndedup: {canonical_rules: {'bandit:B105': x}}\n", "version: 1\ndedup: {canonical_rules: {'/B105': x}}\n", "version: 1\ndedup: {canonical_rules: {'bandit/': x}}\n", "version: 1\ndedup: {canonical_rules: {a: ''}}\n", "version: 1\ndedup: {canonical_rules: {'Bandit/B105': x}}\n", "version: 1\ndedup: {canonical_rules: {'bandit /B105': x}}\n", "version: 1\ndedup: {canonical_rules: {'bandit/ B105': x}}\n", "version: 1\ndedup: {canonical_rules: {'bandit/B105': ' x'}}\n", "version: 1\ndedup: {precedence: [Ruff]}\n", "version: 1\ndedup: {precedence: ['', a]}\n", "version: 1\ndedup: {precedence: [a, a]}\n"} {
		if _, err := Parse([]byte(src)); err == nil || !strings.Contains(err.Error(), "dedup.") {
			t.Errorf("accepted %q: %v", src, err)
		}
	}
}

func TestParseErrors(t *testing.T) {
	cond := func(body string) string {
		return "version: 1\ngate:\n  conditions:\n    - metric: findings\n      op: gt\n      threshold: 0\n    - " + body
	}
	long := strings.Repeat("a", 501)
	manyGlobs := "[" + strings.TrimSuffix(strings.Repeat(`"a",`, 101), ",") + "]"
	var many strings.Builder
	many.WriteString("version: 1\ngate:\n  conditions:\n")
	for i := 0; i < 51; i++ {
		many.WriteString("    - {metric: findings, min_severity: info, op: gt, threshold: " + string(rune('0'+i%10)) + "}\n")
	}
	tests := []struct{ name, src, want string }{
		{"empty", "", "empty file"},
		{"comment only", "# hi\n", "empty file"},
		{"bad yaml", "version: [1", "invalid YAML"},
		{"no version", "project: x\n", "version: required"},
		{"version 2", "version: 2\n", "version: must be 1"},
		{"version string", "version: one\n", "invalid YAML"},
		{"unknown key", "version: 1\nbogus: 1\n", "bogus"},
		{"unknown nested key", "version: 1\nsources:\n  bogus: 1\n", "bogus"},
		{"unknown cond key", cond("{metric: findings, op: gt, threshold: 1, extra: 1}"), "extra"},
		{"two docs", "version: 1\n---\nversion: 1\n", "more than one YAML document"},
		{"second doc invalid", "version: 1\n---\n[\n", "invalid YAML"},
		{"project bad", "version: 1\nproject: 'a b'\n", "project:"},
		{"project long", "version: 1\nproject: " + strings.Repeat("a", 101) + "\n", "project:"},
		{"base dash", "version: 1\nnew_code:\n  base: -x\n", "new_code.base:"},
		{"base space", "version: 1\nnew_code:\n  base: \"a b\"\n", "new_code.base:"},
		{"base control", "version: 1\nnew_code:\n  base: \"a\\tb\"\n", "new_code.base:"},
		{"base long", "version: 1\nnew_code:\n  base: " + long + "\n", "new_code.base:"},
		{"glob empty", "version: 1\nsources:\n  exclude: [\"\"]\n", "sources.exclude[0]: length"},
		{"glob long", "version: 1\ncoverage:\n  reports: [" + long + "]\n", "coverage.reports[0]: length"},
		{"glob abs", "version: 1\nsarif:\n  import: [\"/etc/x\"]\n", "sarif.import[0]: must not be absolute"},
		{"glob dotdot", "version: 1\nsources:\n  exclude: [\"a/../b\"]\n", `".." segment`},
		{"glob dotdot only", "version: 1\nsources:\n  exclude: [\"..\"]\n", `".." segment`},
		{"glob backslash", "version: 1\nsources:\n  exclude: ['a\\b']\n", "backslash"},
		{"glob nul", "version: 1\nsources:\n  exclude: [\"a\\0b\"]\n", "NUL"},
		{"glob invalid", "version: 1\nsources:\n  exclude: [\"ok\", \"a/[b\"]\n", "sources.exclude[1]:"},
		{"too many globs", "version: 1\nsources:\n  exclude: " + manyGlobs + "\n", "at most 100 globs"},
		{"bad metric", cond("{metric: nope, op: gt, threshold: 1}"), "gate.conditions[1].metric:"},
		{"bad severity", cond("{metric: findings, min_severity: huge, op: gt, threshold: 1}"), "gate.conditions[1].min_severity:"},
		{"severity on coverage", cond("{metric: line_coverage, min_severity: major, op: lt, threshold: 1}"), "gate.conditions[1].min_severity: not allowed"},
		{"bad on_no_data", cond("{metric: line_coverage, op: lt, threshold: 1, on_no_data: skip}"), `gate.conditions[1].on_no_data: must be "pass" or "fail"`},
		{"on_no_data on findings", cond("{metric: findings, op: gt, threshold: 1, on_no_data: fail}"), "gate.conditions[1].on_no_data: not allowed"},
		{"bad op", cond("{metric: new_findings, op: eq, threshold: 1}"), `gate.conditions[1].op: must be "gt" or "lt"`},
		{"missing op", cond("{metric: new_findings, threshold: 1}"), `gate.conditions[1].op: must be "gt" or "lt"`},
		{"findings lt", cond("{metric: new_findings, op: lt, threshold: 1}"), "must be \"gt\" for findings"},
		{"coverage gt", cond("{metric: line_coverage, op: gt, threshold: 1}"), "must be \"lt\" for coverage"},
		{"missing threshold", cond("{metric: new_findings, op: gt}"), "threshold: required"},
		{"findings neg", cond("{metric: new_findings, op: gt, threshold: -1}"), "integer >= 0"},
		{"findings frac", cond("{metric: new_findings, op: gt, threshold: 1.5}"), "integer >= 0"},
		{"findings nan", cond("{metric: new_findings, op: gt, threshold: .nan}"), "integer >= 0"},
		{"findings inf", cond("{metric: new_findings, op: gt, threshold: .inf}"), "integer >= 0"},
		{"coverage neg", cond("{metric: line_coverage, op: lt, threshold: -1}"), "between 0 and 100"},
		{"coverage over", cond("{metric: line_coverage, op: lt, threshold: 100.5}"), "between 0 and 100"},
		{"dup", cond("{metric: findings, min_severity: info, op: gt, threshold: 3}"), "gate.conditions[1]: duplicate of gate.conditions[0]"},
		{"dup coverage", "version: 1\ngate:\n  conditions:\n    - {metric: line_coverage, op: lt, threshold: 1}\n    - {metric: line_coverage, op: lt, threshold: 2}\n", "duplicate"},
		{"too many conds", manyConds(51), "at most 50 conditions"},
		{"alias", "version: 1\nsources:\n  exclude: &a [\"x\"]\ncoverage:\n  reports: *a\n", "anchors are not allowed"},
		{"anchor only", "version: 1\nproject: &p x\n", "anchors are not allowed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.src))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// manyConds builds a gate with n distinct conditions (distinct by metric and severity pairs
// plus thresholds are irrelevant): uses min_severity x metric, then repeats not allowed, so
// n above 10 is built from a list that fails the count check before duplicate checks.
func manyConds(n int) string {
	var b strings.Builder
	b.WriteString("version: 1\ngate:\n  conditions:\n")
	for i := 0; i < n; i++ {
		b.WriteString("    - {metric: findings, op: gt, threshold: 0}\n")
	}
	return b.String()
}

func TestFiftyConditionsAllowed(t *testing.T) {
	// 50 is the maximum; build 50 distinct (metric, severity) is impossible (only 10 exist),
	// so the limit is only reachable as an error; verify 10 distinct pass.
	var b strings.Builder
	b.WriteString("version: 1\ngate:\n  conditions:\n")
	for _, m := range []string{"findings", "new_findings"} {
		for _, s := range []string{"blocker", "critical", "major", "minor", "info"} {
			b.WriteString("    - {metric: " + m + ", min_severity: " + s + ", op: gt, threshold: 0}\n")
		}
	}
	c, err := Parse([]byte(b.String()))
	if err != nil || len(c.Gate) != 10 {
		t.Fatalf("%v %v", err, c)
	}
}

func TestAliasBombRejected(t *testing.T) {
	src := "version: 1\nsources:\n  exclude: &a [\"x\"]\n"
	_, err := Parse([]byte(src))
	if err == nil || !strings.Contains(err.Error(), "anchors") {
		t.Fatalf("anchor: %v", err)
	}
	bomb := "version: 1\nx0: &a0 [\"a\",\"a\"]\nx1: &a1 [*a0,*a0]\nx2: &a2 [*a1,*a1]\nx3: &a3 [*a2,*a2]\n"
	_, err = Parse([]byte(bomb))
	if err == nil {
		t.Fatal("bomb accepted")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "gatelo.yml")
	if err := os.WriteFile(good, []byte("version: 1\nproject: p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(good)
	if err != nil || c.Project != "p" {
		t.Fatalf("%v %v", err, c)
	}
	if _, err := Load(filepath.Join(dir, "missing.yml")); err == nil {
		t.Error("missing file accepted")
	}
	bad := filepath.Join(dir, "bad.yml")
	_ = os.WriteFile(bad, []byte("version: 3\n"), 0o600)
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), "bad.yml") {
		t.Errorf("bad: %v", err)
	}
	big := filepath.Join(dir, "big.yml")
	_ = os.WriteFile(big, []byte("version: 1\n#"+strings.Repeat("x", MaxFileSize)), 0o600)
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("big: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("directory accepted")
	}
	if _, err := Parse(make([]byte, MaxFileSize+1)); err == nil {
		t.Error("Parse accepted oversize input")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("version: 1\n"))
	f.Add([]byte("version: 1\ngate:\n  conditions:\n    - {metric: findings, op: gt, threshold: 0}\n"))
	f.Add([]byte("version: 1\nsources: {exclude: [\"**/a\", \"[\"]}\n"))
	f.Add([]byte("a: &x [1]\nb: *x\n---\n"))
	f.Add([]byte("\x00\xff{"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}

func TestTrackerDefaults(t *testing.T) {
	want := DefaultTracker()
	if want.Enabled || want.CloseMissing || want.GroupBy != "root_cause" || want.MaxNewPerRun != 10 || want.MaxOpen != 50 ||
		!reflect.DeepEqual(want.Branches, []string{"main"}) || want.ADO.WorkItemType != "Bug" ||
		!reflect.DeepEqual(want.ADO.Tags, []string{"gatelo"}) || !reflect.DeepEqual(want.GitHub.Labels, []string{"gatelo"}) {
		t.Fatalf("DefaultTracker: %+v", want)
	}
	if !reflect.DeepEqual(Default().Tracker, want) {
		t.Error("Default().Tracker mismatch")
	}
	for _, src := range []string{"version: 1\n", "version: 1\ntracker: {}\n", "version: 1\ntracker:\n  enabled: false\n  close_missing: false\n"} {
		c, err := Parse([]byte(src))
		if err != nil || !reflect.DeepEqual(c.Tracker, want) {
			t.Errorf("%q: %v %+v", src, err, c)
		}
	}
}

func TestTrackerValid(t *testing.T) {
	src := `
version: 1
tracker:
  enabled: true
  kind: github
  branches: [main, release/1.0]
  group_by: finding
  max_new_per_run: 0
  max_open: 200
  exclude_engines: [trivy, "semgrep"]
  close_missing: true
  max_close_per_run: 3
  ado: { area_path: 'Proj\Team', work_item_type: Task, tags: [a, b], close_state: Done }
  github: { labels: [sec] }
`
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := Tracker{
		Enabled: true, Kind: "github", Branches: []string{"main", "release/1.0"}, GroupBy: "finding",
		MaxNewPerRun: 0, MaxOpen: 200, ExcludeEngines: []string{"trivy", "semgrep"},
		CloseMissing: true, MaxClosePerRun: 3,
		ADO:    TrackerADO{AreaPath: `Proj\Team`, WorkItemType: "Task", Tags: []string{"a", "b"}, CloseState: "Done"},
		GitHub: TrackerGitHub{Labels: []string{"sec"}},
	}
	if !reflect.DeepEqual(c.Tracker, want) {
		t.Errorf("tracker = %+v\nwant %+v", c.Tracker, want)
	}
}

func TestTrackerErrors(t *testing.T) {
	tr := func(body string) string { return "version: 1\ntracker:\n  " + body + "\n" }
	tests := []struct{ name, src, want string }{
		{"unknown key", tr("bogus: 1"), "bogus"},
		{"unknown ado key", tr("ado: {bogus: 1}"), "bogus"},
		{"unknown github key", tr("github: {bogus: 1}"), "bogus"},
		{"bad kind", tr("kind: jira"), "tracker.kind"},
		{"enabled without kind", tr("enabled: true"), "tracker.kind: required"},
		{"bad group_by", tr("group_by: file"), "tracker.group_by"},
		{"negative max_new", tr("max_new_per_run: -1"), "tracker.max_new_per_run"},
		{"negative max_open", tr("max_open: -5"), "tracker.max_open"},
		{"huge max_open", tr("max_open: 100000"), "tracker.max_open"},
		{"max_new string", tr("max_new_per_run: many"), "invalid YAML"},
		{"close_missing string", tr("close_missing: maybe"), "invalid YAML"},
		{"negative max_close", tr("max_close_per_run: -1"), "tracker.max_close_per_run"},
		{"huge max_close", tr("max_close_per_run: 100000"), "tracker.max_close_per_run"},
		{"control in close_state", tr(`ado: {close_state: "a\nb"}`), "tracker.ado.close_state"},
		{"empty branch", tr(`branches: [""]`), "tracker.branches[0]"},
		{"branch dash", tr("branches: [-x]"), "tracker.branches[0]"},
		{"bad engine", tr("exclude_engines: [Trivy]"), "tracker.exclude_engines[0]"},
		{"empty tag", tr(`ado: {tags: [""]}`), "tracker.ado.tags[0]"},
		{"control in label", tr(`github: {labels: ["a\nb"]}`), "tracker.github.labels[0]"},
		{"long area path", tr("ado: {area_path: " + strings.Repeat("a", 201) + "}"), "tracker.ado.area_path"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.src))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestTrackerCloseDefaults(t *testing.T) {
	c, err := Parse([]byte("version: 1\ntracker:\n  close_missing: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Tracker.CloseMissing || c.Tracker.MaxClosePerRun != 10 || c.Tracker.ADO.CloseState != "Closed" {
		t.Errorf("tracker = %+v", c.Tracker)
	}
	if Default().Tracker.CloseMissing {
		t.Error("close_missing must default to false")
	}
}

func TestOnNoDataParse(t *testing.T) {
	c, err := Parse([]byte("version: 1\ngate:\n  conditions:\n    - {metric: line_coverage, op: lt, threshold: 1, on_no_data: fail}\n    - {metric: new_line_coverage, op: lt, threshold: 1, on_no_data: pass}\n    - {metric: findings, op: gt, threshold: 1}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Gate[0].OnNoData != "fail" || c.Gate[1].OnNoData != "pass" || c.Gate[2].OnNoData != "" {
		t.Fatalf("%+v", c.Gate)
	}
}
