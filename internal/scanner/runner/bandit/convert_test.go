package bandit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// assertLog mirrors the SARIF 2.1.0 fields ConvertJSON emits, used only to
// assert on the converter's output without coupling the test to byte layout.
type assertLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				Physical struct {
					Artifact struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine   int `json:"startLine"`
						StartColumn int `json:"startColumn"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			Properties map[string]string `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseOut(t *testing.T, raw []byte, root string) assertLog {
	t.Helper()
	out, err := ConvertJSON(raw, root)
	if err != nil {
		t.Fatalf("ConvertJSON: %v", err)
	}
	var log assertLog
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	return log
}

func TestConvertHappyPath(t *testing.T) {
	log := parseOut(t, loadFixture(t, "bandit.json"), "/root")

	if log.Schema == "" || log.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("$schema = %q", log.Schema)
	}
	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "bandit" {
		t.Errorf("tool.driver.name = %q, want bandit", run.Tool.Driver.Name)
	}
	if len(run.Results) != 6 {
		t.Fatalf("results = %d, want 6", len(run.Results))
	}
	// The driver's rule list must carry the ids that appear in results.
	ids := map[string]bool{}
	for _, r := range run.Results {
		ids[r.RuleID] = true
	}
	for _, rule := range run.Tool.Driver.Rules {
		if !ids[rule.ID] {
			t.Errorf("rule %s not in results", rule.ID)
		}
	}
	if len(run.Tool.Driver.Rules) != len(ids) {
		t.Errorf("rules = %d, want %d unique ids", len(run.Tool.Driver.Rules), len(ids))
	}
}

func TestConvertMapsFirstResult(t *testing.T) {
	log := parseOut(t, loadFixture(t, "bandit.json"), "/root")
	got := log.Runs[0].Results[0]

	if got.RuleID != "B404" {
		t.Errorf("ruleId = %q, want B404", got.RuleID)
	}
	if got.Message.Text != "Consider possible security implications associated with the subprocess module." {
		t.Errorf("message = %q, want issue_text", got.Message.Text)
	}
	ruleNames := map[string]string{}
	for _, rule := range log.Runs[0].Tool.Driver.Rules {
		ruleNames[rule.ID] = rule.Name
	}
	if ruleNames[got.RuleID] != "blacklist" {
		t.Errorf("rule name = %q, want Bandit test_name blacklist", ruleNames[got.RuleID])
	}
	if len(got.Locations) != 1 {
		t.Fatalf("locations = %d, want 1", len(got.Locations))
	}
	phys := got.Locations[0].Physical
	if phys.Artifact.URI != "a.py" {
		t.Errorf("uri = %q, want a.py", phys.Artifact.URI)
	}
	if phys.Region.StartLine != 1 {
		t.Errorf("startLine = %d, want 1", phys.Region.StartLine)
	}
	// Bandit's col_offset is 0-based; SARIF's startColumn is 1-based.
	if phys.Region.StartColumn != 1 {
		t.Errorf("startColumn = %d, want 1 (col_offset 0 + 1)", phys.Region.StartColumn)
	}
	if got.Properties["confidence"] != "HIGH" {
		t.Errorf("properties.confidence = %q, want HIGH", got.Properties["confidence"])
	}
	if got.Properties["cweId"] != "CWE-78" || got.Properties["cweLink"] != "https://cwe.mitre.org/data/definitions/78.html" {
		t.Errorf("CWE properties = %#v", got.Properties)
	}
}

func TestConvertRelativeURIFromAbsolute(t *testing.T) {
	root := t.TempDir()
	abs := filepath.Join(root, "pkg", "main.py")
	raw := []byte(`{"results":[{"test_id":"B105","test_name":"hardcoded_password_string","issue_severity":"HIGH","issue_confidence":"MEDIUM","issue_text":"msg","filename":` + jsonQuote(abs) + `,"line_number":10,"col_offset":4}]}`)
	log := parseOut(t, raw, root)
	uri := log.Runs[0].Results[0].Locations[0].Physical.Artifact.URI
	if uri != "pkg/main.py" {
		t.Errorf("uri = %q, want pkg/main.py (forward slashes)", uri)
	}
}

func TestConvertColumn(t *testing.T) {
	log := parseOut(t, loadFixture(t, "bandit.json"), "/root")
	// B105 has col_offset 9, so startColumn must be 10.
	got := log.Runs[0].Results[1]
	if got.RuleID != "B105" {
		t.Fatalf("result 1 ruleId = %q, want B105", got.RuleID)
	}
	if got.Locations[0].Physical.Region.StartColumn != 10 {
		t.Errorf("startColumn = %d, want 10 (col_offset 9 + 1)", got.Locations[0].Physical.Region.StartColumn)
	}
}

func TestConvertSeverities(t *testing.T) {
	log := parseOut(t, loadFixture(t, "bandit.json"), "/root")
	levels := map[string]string{}
	for _, r := range log.Runs[0].Results {
		levels[r.RuleID] = r.Level
	}
	for id, lvl := range levels {
		if lvl != "note" {
			t.Errorf("%s level = %q, want note (LOW)", id, lvl)
		}
	}
}

func TestConvertSeverityMappings(t *testing.T) {
	for _, tc := range []struct{ severity, level string }{{"HIGH", "error"}, {"MEDIUM", "warning"}, {"LOW", "note"}} {
		got, ok := severityLevel(tc.severity)
		if !ok || got != tc.level {
			t.Errorf("severityLevel(%q) = %q, %v; want %q, true", tc.severity, got, ok, tc.level)
		}
	}
}

func TestConvertConfidenceInProperties(t *testing.T) {
	log := parseOut(t, loadFixture(t, "bandit.json"), "/root")
	got := log.Runs[0].Results[1]
	if got.RuleID != "B105" {
		t.Fatalf("result 1 ruleId = %q, want B105", got.RuleID)
	}
	if got.Properties["confidence"] != "MEDIUM" {
		t.Errorf("properties.confidence = %q, want MEDIUM", got.Properties["confidence"])
	}
}

func TestConvertUnknownSeverityFails(t *testing.T) {
	raw := []byte(`{"results":[{"test_id":"B999","test_name":"unknown","issue_severity":"CRITICAL","issue_confidence":"HIGH","issue_text":"x","filename":"a.py","line_number":1,"col_offset":0}]}`)
	_, err := ConvertJSON(raw, "/root")
	if err == nil {
		t.Fatal("unknown severity: want error, got nil")
	}
}

func TestConvertEmptySeverityFails(t *testing.T) {
	raw := []byte(`{"results":[{"test_id":"B999","test_name":"unknown","issue_severity":"","issue_confidence":"HIGH","issue_text":"x","filename":"a.py","line_number":1,"col_offset":0}]}`)
	if _, err := ConvertJSON(raw, "/root"); err == nil {
		t.Fatal("empty severity: want error, got nil")
	}
}

func TestConvertMalformedJSONFails(t *testing.T) {
	if _, err := ConvertJSON([]byte(`{not json`), "/root"); err == nil {
		t.Fatal("malformed JSON: want error, got nil")
	}
	if _, err := ConvertJSON([]byte(`not json at all`), "/root"); err == nil {
		t.Fatal("non-object JSON: want error, got nil")
	}
}

func TestConvertBanditErrorsFailClosed(t *testing.T) {
	_, err := ConvertJSON(loadFixture(t, "bandit-real-errors.json"), "/root")
	if err == nil {
		t.Fatal("non-empty Bandit errors: want error, got nil")
	}
	for _, want := range []string{"1", "./bad.py", "syntax error while parsing AST from file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestConvertErrorControlCharactersAreStripped(t *testing.T) {
	raw := []byte(`{"results":[],"errors":[{"filename":"src/secret\u0007.py","reason":"read\u001b[31m failed"}]}`)
	_, err := ConvertJSON(raw, "/root")
	if err == nil {
		t.Fatal("non-empty Bandit errors: want error, got nil")
	}
	for _, want := range []string{"src/secret.py", "read[31m failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	for _, control := range []byte{0x07, 0x1b} {
		if strings.ContainsRune(err.Error(), rune(control)) {
			t.Errorf("error contains control character %#x: %q", control, err)
		}
	}
}

func TestConvertMissingResultsFails(t *testing.T) {
	if _, err := ConvertJSON([]byte(`{"errors":[]}`), "/root"); err == nil {
		t.Fatal("missing results: want error, got nil")
	}
}

func TestConvertNegativeColumnFails(t *testing.T) {
	raw := []byte(`{"results":[{"test_id":"B105","test_name":"password","issue_severity":"HIGH","issue_confidence":"MEDIUM","issue_text":"x","filename":"a.py","line_number":1,"col_offset":-1}]}`)
	if _, err := ConvertJSON(raw, "/root"); err == nil {
		t.Fatal("negative col_offset: want error, got nil")
	}
}

func TestConvertPathOutsideRootFails(t *testing.T) {
	root := t.TempDir()
	// A file that resolves to a sibling of root, outside it.
	outside := filepath.Join(filepath.Dir(root), "escape.py")
	raw := []byte(`{"results":[{"test_id":"B105","test_name":"password","issue_severity":"HIGH","issue_confidence":"MEDIUM","issue_text":"x","filename":` + jsonQuote(outside) + `,"line_number":1,"col_offset":0}]}`)
	_, err := ConvertJSON(raw, root)
	if err == nil {
		t.Fatal("path outside root: want error, got nil")
	}
	if !strings.Contains(err.Error(), "outside") {
		t.Errorf("error %q, want it to mention outside root", err.Error())
	}
}

func TestConvertMissingTestIDFails(t *testing.T) {
	raw := []byte(`{"results":[{"test_name":"password","issue_severity":"HIGH","issue_confidence":"MEDIUM","issue_text":"x","filename":"a.py","line_number":1,"col_offset":0}]}`)
	if _, err := ConvertJSON(raw, "/root"); err == nil {
		t.Fatal("missing test_id: want error, got nil")
	}
}

func TestConvertMissingTestNameFails(t *testing.T) {
	raw := []byte(`{"results":[{"test_id":"B105","issue_severity":"HIGH","issue_confidence":"MEDIUM","issue_text":"x","filename":"a.py","line_number":1,"col_offset":0}]}`)
	if _, err := ConvertJSON(raw, "/root"); err == nil {
		t.Fatal("missing test_name: want error, got nil")
	}
}

func TestConvertMissingLineFails(t *testing.T) {
	raw := []byte(`{"results":[{"test_id":"B105","test_name":"password","issue_severity":"HIGH","issue_confidence":"MEDIUM","issue_text":"x","filename":"a.py","col_offset":0}]}`)
	if _, err := ConvertJSON(raw, "/root"); err == nil {
		t.Fatal("missing line_number: want error, got nil")
	}
}

func TestConvertMissingColumnFails(t *testing.T) {
	raw := []byte(`{"results":[{"test_id":"B105","test_name":"password","issue_severity":"HIGH","issue_confidence":"MEDIUM","issue_text":"x","filename":"a.py","line_number":1}]}`)
	if _, err := ConvertJSON(raw, "/root"); err == nil {
		t.Fatal("missing col_offset: want error, got nil")
	}
}

func TestConvertNoResultsIsEmptyRun(t *testing.T) {
	// A clean scan has no results: that is a valid, non-empty SARIF run, not an
	// error.
	log := parseOut(t, []byte(`{"results":[]}`), "/root")
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 0 {
		t.Fatalf("empty scan: runs=%d results=%d", len(log.Runs), len(log.Runs[0].Results))
	}
	if log.Runs[0].Tool.Driver.Name != "bandit" {
		t.Errorf("tool.driver.name = %q, want bandit", log.Runs[0].Tool.Driver.Name)
	}
}

func TestOutputIsIndentedJSON(t *testing.T) {
	out, err := ConvertJSON(loadFixture(t, "bandit.json"), "/root")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "\n  ") {
		t.Errorf("output is not indented JSON:\n%s", out)
	}
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Errorf("output is not JSON: %v", err)
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Hardcoded-secret findings must not copy the secret into the report.
func TestConvertRedactsHardcodedSecrets(t *testing.T) {
	log := parseOut(t, loadFixture(t, "bandit-real.json"), "/root")
	seen := false
	for _, r := range log.Runs[0].Results {
		if strings.Contains(r.Message.Text, "hunter2") || strings.Contains(r.Message.Text, "'x'") {
			t.Errorf("message leaks secret: %q", r.Message.Text)
		}
		if strings.HasPrefix(r.RuleID, "B10") && strings.Contains(r.Message.Text, "REDACTED") {
			seen = true
		}
	}
	if !seen {
		t.Error("no redacted hardcoded-password message")
	}
}
