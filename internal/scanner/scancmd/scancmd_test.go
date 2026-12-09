package scancmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gatelo/internal/scanner/sarif"
)

func TestUsageErrors(t *testing.T) {
	root, _ := testRepo(t)
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"server mode", nil, 2},
		{"unexpected argument", []string{"--local", "extra"}, 2},
		{"missing config", []string{"--local", "--root", root, "--config", "missing.yml"}, 2},
		{"missing sarif", []string{"--local", "--root", root, "--sarif", "missing.sarif"}, 2},
		{"bad base", []string{"--local", "--root", root, "--base=-bad"}, 2},
		{"unwritable out", []string{"--local", "--root", root, "--out", "."}, 2},
		{"missing root", []string{"--local", "--root", "missing"}, 2},
		{"help", []string{"-h"}, 0},
		{"missing input", []string{"--local", "--root", root}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := Run(tc.args, &out, &errb); code != tc.want {
				t.Fatalf("code=%d want=%d stderr=%s", code, tc.want, errb.String())
			}
		})
	}
}

func TestLocalScanEndToEnd(t *testing.T) {
	root, base := testRepo(t)
	git(t, root, "add", "src.go")
	git(t, root, "commit", "-m", "change source")

	write(t, root, "gatelo.yml", "version: 1\ngate:\n  conditions:\n    - metric: new_findings\n      min_severity: major\n      op: gt\n      threshold: 1\n    - metric: new_line_coverage\n      op: lt\n      threshold: 80\n")
	write(t, root, "input.sarif", fixtureSARIFResults("tool", findingSpec{"R1", 2, false}, findingSpec{"R2", 1, false}))
	write(t, root, "coverage.info", "SF:src.go\nDA:2,1\nend_of_record\n")
	var out, errb bytes.Buffer
	code := Run([]string{"--local", "--root", root, "--base", base, "--sarif", "input.sarif", "--coverage", "coverage.info", "--out", "merged.sarif"}, &out, &errb)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	for _, want := range []string{"New-code findings: 1", "New-code coverage: 100.0%", "Quality gate: PASSED", "advisory"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q: %s", want, out.String())
		}
	}
	f, err := os.Open(filepath.Join(root, "merged.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := sarif.Parse(f, sarif.Options{Root: root})
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Findings) != 2 || parsed.Findings[0].Location.Path != "src.go" || parsed.Findings[0].Location.StartLine != 1 || parsed.Findings[0].EngineRuleID != "R2" || parsed.Findings[1].Location.StartLine != 2 || parsed.Findings[1].EngineRuleID != "R1" || parsed.Findings[0].Severity != "major" || parsed.Findings[1].Severity != "major" {
		t.Fatalf("re-imported findings = %#v", parsed.Findings)
	}
}

func TestSuppressedFindingExcludedFromSummaryAndGate(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "gatelo.yml", "version: 1\ngate:\n  conditions:\n    - metric: new_findings\n      min_severity: major\n      op: gt\n      threshold: 0\n")
	write(t, root, "input.sarif", fixtureSARIFResults("tool", findingSpec{"R1", 2, true}))
	var out, errb bytes.Buffer
	if code := Run([]string{"--local", "--root", root, "--sarif", "input.sarif"}, &out, &errb); code != 0 {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	for _, want := range []string{"major=0", "New-code findings: 0", "Suppressed findings: 1", "Quality gate: PASSED"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q: %s", want, out.String())
		}
	}
}

func TestNoSARIFWarning(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "coverage.info", "SF:src.go\nDA:2,1\nend_of_record\n")
	var out, errb bytes.Buffer
	if code := Run([]string{"--local", "--root", root, "--coverage", "coverage.info"}, &out, &errb); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "gatelo scan: no SARIF input; nothing was analysed") {
		t.Errorf("stderr=%s", errb.String())
	}
}

func TestNoInputHasNoGateOutput(t *testing.T) {
	root, _ := testRepo(t)
	var out, errb bytes.Buffer
	if code := Run([]string{"--local", "--root", root}, &out, &errb); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(errb.String(), "nothing to analyse") || out.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", out.String(), errb.String())
	}
}

func TestReportsSkippedLines(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "bad.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"tool"}},"results":[{"ruleId":"R","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"../outside.go"},"region":{"startLine":1}}}]}]}]}`)
	write(t, root, "bad.info", "SF:/outside.go\nDA:1,1\nend_of_record\n")
	var out, errb bytes.Buffer
	if code := Run([]string{"--local", "--root", root, "--sarif", "bad.sarif", "--allow-skipped-sarif", "--coverage", "bad.info"}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	for _, want := range []string{`SARIF "bad.sarif": skipped 1 item(s)`, `coverage "bad.info": skipped 1 item(s)`} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("missing %q in %s", want, errb.String())
		}
	}
}

func TestSubdirectoryRootNewCodeFindingAndCoverage(t *testing.T) {
	root, _ := testRepo(t)
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, root, "sub/src.go", "package demo\n")
	git(t, root, "add", ".")
	git(t, root, "commit", "-m", "sub base")
	base := strings.TrimSpace(git(t, root, "rev-parse", "HEAD"))
	write(t, root, "sub/src.go", "package demo\nfunc changed() {}\n")
	write(t, root, "sub/r.sarif", fixtureSARIFResults("tool", findingSpec{"R1", 2, false}))
	write(t, root, "sub/c.info", "SF:src.go\nDA:2,1\nend_of_record\n")
	write(t, root, "sub/gatelo.yml", "version: 1\ngate:\n  conditions:\n    - {metric: new_findings, op: gt, threshold: 10}\n    - {metric: new_line_coverage, op: lt, threshold: 100}\n")
	var out, errb bytes.Buffer
	if code := Run([]string{"--local", "--root", filepath.Join(root, "sub"), "--base", base, "--sarif", "r.sarif", "--coverage", "c.info"}, &out, &errb); code != 0 {
		t.Fatalf("code=%d %s %s", code, out.String(), errb.String())
	}
	for _, s := range []string{"New-code findings: 1", "New-code coverage: 100.0%"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %q in %s", s, out.String())
		}
	}
}

func TestSubdirectoryRootIgnoresChangedFilesOutsideRoot(t *testing.T) {
	root := t.TempDir()
	git(t, root, "init")
	git(t, root, "config", "user.email", "test@example.invalid")
	git(t, root, "config", "user.name", "Test")
	if err := os.MkdirAll(filepath.Join(root, "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub", "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, root, "other/src.go", "package demo\nfunc base() {}\n")
	write(t, root, "sub/other/src.go", "package demo\nfunc unchanged() {}\n")
	git(t, root, "add", ".")
	git(t, root, "commit", "-m", "base")
	base := strings.TrimSpace(git(t, root, "rev-parse", "HEAD"))
	write(t, root, "other/src.go", "package demo\nfunc changed() {}\n")

	sub := filepath.Join(root, "sub")
	write(t, sub, "input.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"tool"}},"results":[{"ruleId":"R1","level":"error","message":{"text":"problem"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"other/src.go"},"region":{"startLine":2}}}]}]}]}`)
	write(t, sub, "gatelo.yml", "version: 1\ngate:\n  conditions:\n    - metric: new_findings\n      min_severity: major\n      op: gt\n      threshold: 0\n")
	var out, errb bytes.Buffer
	code := Run([]string{"--local", "--root", sub, "--base", base, "--sarif", "input.sarif"}, &out, &errb)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	if !strings.Contains(out.String(), "New-code findings: 0") {
		t.Errorf("stdout missing zero new-code findings: %s", out.String())
	}
}

func TestConfiguredDedupPrecedence(t *testing.T) {
	r, _ := testRepo(t)
	write(t, r, "gatelo.yml", "version: 1\ngate: {conditions: []}\ndedup:\n  canonical_rules: {ruff/R: same, bandit/B: same}\n  precedence: [bandit, ruff]\n")
	write(t, r, "a.sarif", fixtureSARIFResults("ruff", findingSpec{"R", 2, false}))
	write(t, r, "b.sarif", fixtureSARIFResults("bandit", findingSpec{"B", 2, false}))
	var out, errb bytes.Buffer
	if code := Run([]string{"--local", "--root", r, "--sarif", "a.sarif", "--sarif", "b.sarif", "--out", "out.sarif"}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	if !strings.Contains(errb.String(), "deduplicated 1") {
		t.Fatal(errb.String())
	}
	f, err := os.Open(filepath.Join(r, "out.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := sarif.Parse(f, sarif.Options{Root: r})
	f.Close()
	if err != nil || len(parsed.Findings) != 1 || parsed.Findings[0].EngineRuleID != "B" {
		t.Fatalf("%v %#v", err, parsed)
	}
	write(t, r, "gatelo.yml", "version: 1\ngate: {conditions: []}\ndedup:\n  canonical_rules: {ruff/R: same, bandit/B: same}\n  precedence: [ruff, bandit]\n")
	out.Reset()
	errb.Reset()
	if code := Run([]string{"--local", "--root", r, "--sarif", "a.sarif", "--sarif", "b.sarif", "--out", "out2.sarif"}, &out, &errb); code != 0 {
		t.Fatal(code, errb.String())
	}
	f, err = os.Open(filepath.Join(r, "out2.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = sarif.Parse(f, sarif.Options{Root: r})
	f.Close()
	if err != nil || len(parsed.Findings) != 1 || parsed.Findings[0].EngineRuleID != "R" {
		t.Fatalf("%v %#v", err, parsed)
	}
}

func TestLocalScanGateFailure(t *testing.T) {
	root, base := testRepo(t)
	write(t, root, "gatelo.yml", "version: 1\ngate:\n  conditions:\n    - metric: new_findings\n      min_severity: major\n      op: gt\n      threshold: 0\n")
	write(t, root, "input.sarif", fixtureSARIFResults("tool", findingSpec{"R1", 2, false}))
	var out, errb bytes.Buffer
	if code := Run([]string{"--local", "--root", root, "--base", base, "--sarif", "input.sarif"}, &out, &errb); code != 1 {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	if !strings.Contains(out.String(), "Quality gate: FAILED") {
		t.Errorf("stdout=%s", out.String())
	}
}

func testRepo(t *testing.T) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	root := t.TempDir()
	git(t, root, "init")
	git(t, root, "config", "user.email", "test@example.invalid")
	git(t, root, "config", "user.name", "Test")
	write(t, root, "src.go", "package demo\n")
	git(t, root, "add", ".")
	git(t, root, "commit", "-m", "base")
	base := strings.TrimSpace(git(t, root, "rev-parse", "HEAD"))
	write(t, root, "src.go", "package demo\nfunc changed() {}\n")
	return root, base
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", dir}, args...)...)
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, b)
	}
	return string(b)
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type findingSpec struct {
	rule       string
	line       int
	suppressed bool
}

func fixtureSARIFResults(tool string, findings ...findingSpec) string {
	results := make([]string, 0, len(findings))
	for _, f := range findings {
		suppression := ""
		if f.suppressed {
			suppression = `,"suppressions":[{"kind":"external"}]`
		}
		results = append(results, `{"ruleId":"`+f.rule+`","level":"error","message":{"text":"problem"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src.go"},"region":{"startLine":`+strconv.Itoa(f.line)+`}}}]`+suppression+`}`)
	}
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + tool + `"}},"results":[` + strings.Join(results, ",") + `]}]}`
}

func TestCritFixSkippedSARIF(t *testing.T) {
	root, _ := testRepo(t)
	const prefix = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[{"id":"N","defaultConfiguration":{"level":"none"}}]}},"results":[`
	const nonFailures = `{"kind":"pass"},{"level":"none","ruleId":"R"},{"ruleId":"N"}`
	const suffix = `]}]}`
	args := []string{"--local", "--root", root, "--sarif", "critfix.sarif"}
	write(t, root, "critfix.sarif", prefix+nonFailures+suffix)
	var out, stderr bytes.Buffer
	if code := Run(args, &out, &stderr); code != 0 || !strings.Contains(stderr.String(), "skipped 3 item(s)") {
		t.Fatalf("non-failure skips: code=%d stderr=%s", code, &stderr)
	}

	const failures = `,{"ruleId":"R","level":"error","locations":[{}]},{"kind":"fail","ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go","uriBaseId":"MISSING"}}}]}`
	write(t, root, "critfix.sarif", prefix+nonFailures+failures+suffix)
	stderr.Reset()
	if code := Run(args, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "skipped 2 failure result(s), first: location: no physicalLocation") {
		t.Fatalf("failure skips: code=%d stderr=%s", code, &stderr)
	}
	stderr.Reset()
	if code := Run(append(args, "--allow-skipped-sarif"), &out, &stderr); code != 0 || !strings.Contains(stderr.String(), "skipped 5 item(s)") {
		t.Fatalf("opt-in: code=%d stderr=%s", code, &stderr)
	}
}

func TestCrit2ImportProbe(t *testing.T) {
	root, _ := testRepo(t)
	for _, tc := range []struct {
		name, fields string
		allow        bool
		want         int
	}{
		{"fail", `"level":"error"`, false, 2},
		{"allow", `"level":"error"`, true, 0},
		{"explicit_fail_none", `"kind":"fail","level":"none"`, false, 2},
		{"rule_score_with_none", `"level":"none"`, false, 2},
		{"rule_score_with_none_allowed", `"level":"none"`, true, 0},
		{"result_score_implicit_kind", `"level":"none","properties":{"security-severity":10}`, false, 2},
		{"severity_with_none", `"kind":"fail","level":"none","properties":{"security-severity":10}`, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := ""
			if strings.HasPrefix(tc.name, "rule_score") {
				rules = `,"rules":[{"id":"R","properties":{"security-severity":"10"}}]`
			}
			doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"` + rules + `}},"invocations":[{"executionSuccessful":false}],"results":[{"ruleId":"R",` + tc.fields + `,"locations":[{}]}]}]}`
			write(t, root, "probe.sarif", doc)
			args := []string{"--local", "--root", root, "--sarif", "probe.sarif"}
			if tc.allow {
				args = append(args, "--allow-skipped-sarif")
			}
			var out, stderr bytes.Buffer
			code := Run(args, &out, &stderr)
			t.Logf("exit=%d stderr=%q", code, strings.TrimSpace(stderr.String()))
			if code != tc.want {
				t.Errorf("want exit=%d", tc.want)
			}
		})
	}
}
