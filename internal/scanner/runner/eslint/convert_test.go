package eslint

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// assertLog mirrors the SARIF 2.1.0 fields Convert emits, used only to assert on
// the converter's output without coupling the test to byte layout.
type assertLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID string `json:"id"`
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
						EndLine     int `json:"endLine"`
						EndColumn   int `json:"endColumn"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			Properties map[string]string `json:"properties"`
		} `json:"results"`
	} `json:"runs"`
}

// parseOut runs Convert and decodes its SARIF, failing the test on any error.
func parseOut(t *testing.T, raw []byte, root string, analysed map[string]bool) assertLog {
	t.Helper()
	out, err := Convert(raw, root, analysed)
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	var log assertLog
	if err := json.Unmarshal(out, &log); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	return log
}

// mustConvert runs Convert and fails the test if it returns an error.
func mustConvert(t *testing.T, raw []byte, root string, analysed map[string]bool) []byte {
	t.Helper()
	out, err := Convert(raw, root, analysed)
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	return out
}

// TestConvertESLintJSON is plan test 1: a lintFiles fixture converts to SARIF
// with the right ruleId, line/column/endLine/endColumn, level, relative uri and
// gatelo severity.
func TestConvertESLintJSON(t *testing.T) {
	root := t.TempDir()
	analysed := map[string]bool{
		"src/app.js": true,
		"src/lib.js": true,
		"clean.js":   true,
	}
	raw := []byte(`[
	  {
	    "filePath": ` + jsonQuote(filepath.Join(root, "src", "app.js")) + `,
	    "messages": [
	      {"ruleId":"no-eval","severity":2,"message":"eval is not allowed.","line":3,"column":5,"endLine":3,"endColumn":12,"fatal":false},
	      {"ruleId":"eqeqeq","severity":1,"message":"Expected '===' and instead saw '=='.","line":9,"column":10,"fatal":false},
	      {"ruleId":null,"severity":2,"message":"'a' is defined but never used.","line":1,"column":1,"fatal":true}
	    ],
	    "suppressedMessages": []
	  },
	  {
	    "filePath": ` + jsonQuote(filepath.Join(root, "src", "lib.js")) + `,
	    "messages": [
	      {"ruleId":"no-new-func","severity":2,"message":"The Function constructor is eval.","line":1,"column":1,"endLine":1,"endColumn":30,"fatal":false}
	    ],
	    "suppressedMessages": []
	  },
	  {
	    "filePath": ` + jsonQuote(filepath.Join(root, "clean.js")) + `,
	    "messages": [],
	    "suppressedMessages": []
	  }
	]`)

	log := parseOut(t, raw, root, analysed)

	if log.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("$schema = %q", log.Schema)
	}
	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "eslint" {
		t.Errorf("tool.driver.name = %q, want eslint", run.Tool.Driver.Name)
	}
	// The fatal parse error must not produce a result: the three non-fatal
	// messages become three findings.
	if len(run.Results) != 3 {
		t.Fatalf("results = %d, want 3 (fatal skipped)", len(run.Results))
	}

	// The first result is the no-eval error.
	got := run.Results[0]
	if got.RuleID != "no-eval" {
		t.Errorf("result[0].ruleId = %q, want no-eval", got.RuleID)
	}
	if got.Level != "error" {
		t.Errorf("no-eval level = %q, want error (severity 2)", got.Level)
	}
	if got.Message.Text != "eval is not allowed." {
		t.Errorf("message = %q", got.Message.Text)
	}
	phys := got.Locations[0].Physical
	if phys.Artifact.URI != "src/app.js" {
		t.Errorf("uri = %q, want src/app.js (relative, forward slash)", phys.Artifact.URI)
	}
	if phys.Region.StartLine != 3 || phys.Region.StartColumn != 5 {
		t.Errorf("start = %d:%d, want 3:5", phys.Region.StartLine, phys.Region.StartColumn)
	}
	if phys.Region.EndLine != 3 || phys.Region.EndColumn != 12 {
		t.Errorf("end = %d:%d, want 3:12", phys.Region.EndLine, phys.Region.EndColumn)
	}
	// no-eval is a security rule: it carries a high security-severity score,
	// which the SARIF parser reads, even though level alone would be medium.
	if got.Properties["security-severity"] != "8.0" {
		t.Errorf("no-eval security-severity = %q, want 8.0", got.Properties["security-severity"])
	}

	// The driver's rule list carries every rule id that appears in a result.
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

// TestConvertSeverityMapping checks the level and default gatelo severity for
// each ESLint severity.
func TestConvertSeverityMapping(t *testing.T) {
	for _, tc := range []struct {
		severity       int
		ruleID         string
		level          string
		gateloSeverity string
	}{
		{2, "no-undef", "error", "medium"},
		{1, "no-unused-vars", "warning", "low"},
	} {
		raw := []byte(`[{"filePath":` + jsonQuote("/root/a.js") + `,"messages":[{"ruleId":` +
			jsonQuote(tc.ruleID) + `,"severity":` + itoa(tc.severity) + `,"message":"m","line":1,"column":1,"fatal":false}],"suppressedMessages":[]}]`)
		log := parseOut(t, raw, "/root", map[string]bool{"a.js": true})
		got := log.Runs[0].Results[0]
		if got.Level != tc.level {
			t.Errorf("severity %d level = %q, want %q", tc.severity, got.Level, tc.level)
		}
		// Non-security rules carry no security-severity: the parser derives
		// medium from "error" and low from "warning".
		if s, ok := got.Properties["security-severity"]; ok {
			t.Errorf("severity %d security-severity = %q, want absent (%s from level)", tc.severity, s, tc.gateloSeverity)
		}
	}
}

// TestConvertSecurityRulesAreHigh checks that the security rules map to a high
// gatelo severity even when ESLint only warns about them.
func TestConvertSecurityRulesAreHigh(t *testing.T) {
	for _, rule := range []string{"no-eval", "no-implied-eval", "no-new-func"} {
		raw := []byte(`[{"filePath":` + jsonQuote("/root/a.js") + `,"messages":[{"ruleId":` +
			jsonQuote(rule) + `,"severity":1,"message":"m","line":1,"column":1,"fatal":false}],"suppressedMessages":[]}]`)
		log := parseOut(t, raw, "/root", map[string]bool{"a.js": true})
		got := log.Runs[0].Results[0]
		if got.Properties["security-severity"] != "8.0" {
			t.Errorf("%s security-severity = %q, want 8.0", rule, got.Properties["security-severity"])
		}
		// A warning severity still yields a warning level; only the gatelo
		// severity is bumped.
		if got.Level != "warning" {
			t.Errorf("%s level = %q, want warning (severity 1)", rule, got.Level)
		}
	}
}

// TestConvertSkipsFatalMessages checks that a fatal parse error produces no
// result, while a non-fatal message in the same file does.
func TestConvertSkipsFatalMessages(t *testing.T) {
	raw := []byte(`[{"filePath":` + jsonQuote("/root/a.js") + `,"messages":[` +
		`{"ruleId":null,"severity":2,"message":"parse error","line":4,"column":1,"fatal":true},` +
		`{"ruleId":"no-undef","severity":2,"message":"undef","line":5,"column":2,"endLine":5,"endColumn":4,"fatal":false}` +
		`],"suppressedMessages":[]}]`)
	log := parseOut(t, raw, "/root", map[string]bool{"a.js": true})
	if len(log.Runs[0].Results) != 1 {
		t.Fatalf("results = %d, want 1 (fatal skipped)", len(log.Runs[0].Results))
	}
	if got := log.Runs[0].Results[0]; got.RuleID != "no-undef" {
		t.Errorf("ruleId = %q, want no-undef", got.RuleID)
	}
}

// TestConvertPathOutsideRootFails rejects a finding that names a file outside
// the scan root.
func TestConvertPathOutsideRootFails(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(filepath.Dir(root), "escape.js")
	raw := []byte(`[{"filePath":` + jsonQuote(outside) + `,"messages":[{"ruleId":"no-eval","severity":2,"message":"m","line":1,"column":1,"fatal":false}],"suppressedMessages":[]}]`)
	_, err := Convert(raw, root, map[string]bool{"../escape.js": true})
	if err == nil {
		t.Fatal("path outside root: want error, got nil")
	}
	if !strings.Contains(err.Error(), "outside") {
		t.Errorf("error %q, want it to mention outside root", err.Error())
	}
}

// TestConvertNotAnalysedFails rejects a finding for a file that was not in the
// analysed set.
func TestConvertNotAnalysedFails(t *testing.T) {
	root := t.TempDir()
	// "a.js" is inside root but was not analysed.
	raw := []byte(`[{"filePath":` + jsonQuote(filepath.Join(root, "a.js")) + `,"messages":[{"ruleId":"no-eval","severity":2,"message":"m","line":1,"column":1,"fatal":false}],"suppressedMessages":[]}]`)
	_, err := Convert(raw, root, map[string]bool{"b.js": true})
	if err == nil {
		t.Fatal("file not analysed: want error, got nil")
	}
	if !strings.Contains(err.Error(), "not analysed") {
		t.Errorf("error %q, want it to mention not analysed", err.Error())
	}
}

// TestConvertNilAnalysedSkipsTheSetCheck checks that a nil analysed set skips
// the "not analysed" check (the caller did not supply one) but the outside-root
// check still holds.
func TestConvertNilAnalysedSkipsTheSetCheck(t *testing.T) {
	root := t.TempDir()
	raw := []byte(`[{"filePath":` + jsonQuote(filepath.Join(root, "a.js")) + `,"messages":[{"ruleId":"no-eval","severity":2,"message":"m","line":1,"column":1,"fatal":false}],"suppressedMessages":[]}]`)
	if _, err := Convert(raw, root, nil); err != nil {
		t.Fatalf("nil analysed: want success, got %v", err)
	}
}

// TestConvertMalformedJSONFails rejects input that is not a JSON array.
func TestConvertMalformedJSONFails(t *testing.T) {
	if _, err := Convert([]byte(`{not json`), "/root", nil); err == nil {
		t.Fatal("malformed JSON: want error, got nil")
	}
	if _, err := Convert([]byte(`not json at all`), "/root", nil); err == nil {
		t.Fatal("non-JSON input: want error, got nil")
	}
	// A JSON object is not the lintFiles array shape.
	if _, err := Convert([]byte(`{"filePath":"a.js"}`), "/root", nil); err == nil {
		t.Fatal("object, not array: want error, got nil")
	}
}

// TestConvertUnknownSeverityFails rejects a message whose severity is not 1 or 2.
func TestConvertUnknownSeverityFails(t *testing.T) {
	raw := []byte(`[{"filePath":` + jsonQuote("/root/a.js") + `,"messages":[{"ruleId":"no-eval","severity":0,"message":"m","line":1,"column":1,"fatal":false}],"suppressedMessages":[]}]`)
	if _, err := Convert(raw, "/root", map[string]bool{"a.js": true}); err == nil {
		t.Fatal("severity 0: want error, got nil")
	}
}

// TestConvertEmptyRun is a clean scan: a valid, non-empty SARIF run with no
// results.
func TestConvertEmptyRun(t *testing.T) {
	log := parseOut(t, []byte(`[]`), "/root", map[string]bool{})
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 0 {
		t.Fatalf("empty scan: runs=%d results=%d", len(log.Runs), len(log.Runs[0].Results))
	}
	if log.Runs[0].Tool.Driver.Name != "eslint" {
		t.Errorf("tool.driver.name = %q, want eslint", log.Runs[0].Tool.Driver.Name)
	}
}

// TestConvertOutputIsIndentedJSON checks the output shape of a non-trivial scan.
func TestConvertOutputIsIndentedJSON(t *testing.T) {
	out := mustConvert(t, []byte(`[{"filePath":`+jsonQuote("/root/a.js")+`,"messages":[{"ruleId":"no-eval","severity":2,"message":"m","line":1,"column":1,"fatal":false}],"suppressedMessages":[]}]`), "/root", map[string]bool{"a.js": true})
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

func itoa(i int) string {
	return strconv.Itoa(i)
}
