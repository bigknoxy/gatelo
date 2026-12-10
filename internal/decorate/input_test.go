package decorate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

const goodResult = `{"schema":1,"status":"failed","conditions":[{"metric":"new_findings","min_severity":"major","op":"gt","threshold":0,"value":2,"status":"failed","detail":"2 new findings"}],"gatelo_version":"dev","counts":{"findings":3,"new_findings":2,"suppressed":1}}`

func finding(engine, rule, path string, sev model.Severity) model.Finding {
	return model.Finding{
		EngineID:     engine,
		EngineRuleID: rule,
		Location:     model.Location{Path: path, StartLine: 3},
		Message:      "message " + rule,
		Severity:     sev,
		IsNewCode:    true,
	}
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeSARIF(t *testing.T, fs ...model.Finding) string {
	t.Helper()
	var b bytes.Buffer
	if err := sarif.WriteRun(&b, sarif.Tool{Name: "gatelo"}, fs, nil, nil, sarif.MarkOldCode()); err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "r.sarif", b.String())
}

func TestLoadKeepsOnlyNewUnsuppressedFindings(t *testing.T) {
	old := finding("ruff", "OLD", "old.py", model.SeverityMajor)
	old.IsNewCode = false
	quiet := finding("ruff", "QUIET", "q.py", model.SeverityMajor)
	quiet.Suppressed = &model.Suppression{Kind: "inline"}
	r, err := Load(
		writeSARIF(t, old, quiet,
			finding("ruff", "NEW", "a.py", model.SeverityMajor),
			finding("gosec", "G101", "b.go", model.SeverityMinor)),
		writeFile(t, "r.json", goodResult))
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, f := range r.Findings {
		rules = append(rules, f.EngineRuleID)
	}
	if got := strings.Join(rules, ","); got != "NEW,G101" {
		t.Fatalf("findings = %s", got)
	}
	if r.Counts[model.SeverityMajor] != 1 || r.Counts[model.SeverityMinor] != 1 {
		t.Errorf("counts = %v", r.Counts)
	}
	if len(r.SecurityCounts) != 1 || r.SecurityCounts[model.SeverityMinor] != 1 {
		t.Errorf("security counts = %v", r.SecurityCounts)
	}
	if r.Gate.Status != "failed" || len(r.Gate.Conditions) != 1 || r.Gate.Conditions[0].Value != 2 {
		t.Errorf("gate = %+v", r.Gate)
	}
}

func TestLoadRejectsBadResultFile(t *testing.T) {
	good := writeSARIF(t)
	for name, content := range map[string]string{
		"unknown field":        strings.Replace(goodResult, `"schema":1`, `"schema":1,"extra":true`, 1),
		"unknown nested field": strings.Replace(goodResult, `"op":"gt"`, `"op":"gt","extra":1`, 1),
		"schema 2":             strings.Replace(goodResult, `"schema":1`, `"schema":2`, 1),
		"no schema":            strings.Replace(goodResult, `"schema":1,`, ``, 1),
		"status":               strings.Replace(goodResult, `"status":"failed","conditions"`, `"status":"ok","conditions"`, 1),
		"condition status":     strings.Replace(goodResult, `"status":"failed","detail"`, `"status":"maybe","detail"`, 1),
		"passed with failure":  strings.Replace(goodResult, `"status":"failed","conditions"`, `"status":"passed","conditions"`, 1),
		"head sha":             strings.Replace(goodResult, `"schema":1`, `"schema":1,"head_sha":"main"`, 1),
		"trailing data":        goodResult + `{}`,
		"too large":            goodResult + strings.Repeat(" ", 1<<20),
		"not json":             "passed",
		"empty":                "",
	} {
		if _, err := Load(good, writeFile(t, "r.json", content)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestLoadRejectsBadSARIF(t *testing.T) {
	result := writeFile(t, "r.json", goodResult)
	for name, content := range map[string]string{
		"not json":       "nope",
		"no runs":        `{"version":"2.1.0","runs":[]}`,
		"skipped result": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gatelo"}},"results":[{"ruleId":"x","level":"error","message":{"text":"m"}}]}]}`,
	} {
		if _, err := Load(writeFile(t, "r.sarif", content), result); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing"), result); err == nil {
		t.Error("missing SARIF: no error")
	}
}
