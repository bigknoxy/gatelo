package sarif

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"gatelo/internal/scanner/model"
)

func parseStr(t *testing.T, s string, opt Options) *Result {
	t.Helper()
	r, err := Parse(strings.NewReader(s), opt)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return r
}

// one wraps a result (and optional run-level JSON members) into a log.
func one(result string, runExtra string) string {
	if runExtra != "" {
		runExtra = "," + runExtra
	}
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":[` + result + `]` + runExtra + `}]}`
}

func resAt(uri string) string {
	return fmt.Sprintf(`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":%q}}}]}`, uri)
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name, in, want string
		opt            Options
	}{
		{"invalid json", `{`, "invalid JSON", Options{}},
		{"not an object", `[1]`, "invalid JSON", Options{}},
		{"missing version", `{"runs":[]}`, "missing", Options{}},
		{"wrong version", `{"version":"2.0.0","runs":[]}`, "unsupported version", Options{}},
		{"too big", `{"version":"2.1.0","runs":[]}`, "limit", Options{MaxBytes: 10}},
		{"empty driver name", `{"version":"2.1.0","runs":[{"tool":{"driver":{}},"results":[]}]}`, "driver.name", Options{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.in), tc.opt)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, fmt.Errorf("boom") }

func TestParseReadError(t *testing.T) {
	if _, err := Parse(errReader{}, Options{}); err == nil {
		t.Fatal("want error")
	}
}

func TestSizeLimitBoundary(t *testing.T) {
	in := `{"version":"2.1.0","runs":[]}`
	if _, err := Parse(strings.NewReader(in), Options{MaxBytes: int64(len(in))}); err != nil {
		t.Fatalf("exact size must pass: %v", err)
	}
	if _, err := Parse(strings.NewReader(in), Options{MaxBytes: int64(len(in)) - 1}); err == nil {
		t.Fatal("one byte over must fail")
	}
}

func TestUnknownFieldsIgnored(t *testing.T) {
	in := `{"version":"2.1.0","zzz":{"a":1},"runs":[{"extra":[1],"tool":{"driver":{"name":"T","x":1}},"results":[
	{"ruleId":"R","bogus":true,"message":{"text":"m","weird":1},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go","q":1}}}]}]}]}`
	r := parseStr(t, in, Options{})
	if len(r.Findings) != 1 {
		t.Fatalf("findings = %d", len(r.Findings))
	}
}

func TestEngineID(t *testing.T) {
	mk := func(name string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":` + fmt.Sprintf("%q", name) + `}},"results":[` + resAt("a.go") + `]}]}`
	}
	tests := []struct {
		name string
		opt  Options
		want string
	}{
		{"Microsoft (R) Visual C# Compiler", Options{}, "microsoft-r-visual-c-compiler"},
		{"ESLint", Options{}, "eslint"},
		{"my_tool.v2-x", Options{}, "my_tool.v2-x"},
		{"Whatever", Options{EngineID: "custom"}, "custom"},
		{"", Options{EngineID: "custom"}, "custom"},
	}
	for _, tc := range tests {
		r := parseStr(t, mk(tc.name), tc.opt)
		if got := r.Findings[0].EngineID; got != tc.want {
			t.Errorf("name %q: engine = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRuleID(t *testing.T) {
	rules := `"x":1`
	loc := `"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]`
	tests := []struct {
		name, result, want string
	}{
		{"ruleId", `{"ruleId":"A",` + loc + `}`, "A"},
		{"rule.id", `{"rule":{"id":"B"},` + loc + `}`, "B"},
		{"ruleIndex", `{"ruleIndex":1,` + loc + `}`, "R1"},
		{"rule.index", `{"rule":{"index":0},` + loc + `}`, "R0"},
		{"negative index", `{"ruleIndex":-1,` + loc + `}`, ""},
		{"none", `{` + loc + `}`, ""},
	}
	_ = rules
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[{"id":"R0"},{"id":"R1"}]}},"results":[` + tc.result + `]}]}`
			r := parseStr(t, in, Options{})
			if tc.want == "" {
				if len(r.Findings) != 0 || len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, "rule id") {
					t.Fatalf("want skip, got %+v", r)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].EngineRuleID != tc.want {
				t.Fatalf("got %+v", r)
			}
		})
	}
}

func TestKind(t *testing.T) {
	loc := `"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]`
	for kind, keep := range map[string]bool{"fail": true, "pass": false, "open": false, "notApplicable": false, "review": false, "informational": false} {
		r := parseStr(t, one(`{"kind":"`+kind+`",`+loc+`}`, ""), Options{})
		if (len(r.Findings) == 1) != keep {
			t.Errorf("kind %q: findings=%d", kind, len(r.Findings))
		}
		if !keep && (len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, "kind")) {
			t.Errorf("kind %q: skipped=%+v", kind, r.Skipped)
		}
	}
}

func TestSeverity(t *testing.T) {
	tests := []struct {
		name       string
		level      string
		ruleLevel  string
		resultProp string
		ruleProp   string
		want       model.Severity
	}{
		{"error", "error", "", "", "", model.SeverityMajor},
		{"warning", "warning", "", "", "", model.SeverityMinor},
		{"note", "note", "", "", "", model.SeverityInfo},
		{"none", "none", "", "", "", model.SeverityInfo},
		{"default warning", "", "", "", "", model.SeverityMinor},
		{"rule default", "", "error", "", "", model.SeverityMajor},
		{"result beats rule", "note", "error", "", "", model.SeverityInfo},
		{"sec 9.0", "note", "", `"9.0"`, "", model.SeverityBlocker},
		{"sec 7 number", "note", "", `7`, "", model.SeverityCritical},
		{"sec 6.9", "note", "", `"6.9"`, "", model.SeverityMajor},
		{"sec 4", "note", "", `"4.0"`, "", model.SeverityMajor},
		{"sec 3.9 does not lower", "error", "", `3.9`, "", model.SeverityMajor},
		{"sec 0 falls back", "error", "", `"0.0"`, "", model.SeverityMajor},
		{"rule sec", "warning", "", "", `"8.1"`, model.SeverityCritical},
		{"result_sec_does_not_hide_rule_sec", "warning", "", `"2.0"`, `"9.5"`, model.SeverityBlocker},
		{"rule sec 9.5 result sec 2 level error", "error", "", `"2.0"`, `"9.5"`, model.SeverityBlocker},
		{"rule sec 9.5 result sec 2 no level", "", "", `"2.0"`, `"9.5"`, model.SeverityBlocker},
		{"result sec 9.5 rule sec 2", "warning", "", `"9.5"`, `"2.0"`, model.SeverityBlocker},
		{"rule sec 2 result sec 2 level error", "error", "", `"2.0"`, `"2.0"`, model.SeverityMajor},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule := `{"id":"R"`
			if tc.ruleLevel != "" {
				rule += `,"defaultConfiguration":{"level":"` + tc.ruleLevel + `"}`
			}
			if tc.ruleProp != "" {
				rule += `,"properties":{"security-severity":` + tc.ruleProp + `}`
			}
			rule += `}`
			res := `{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]`
			if tc.level != "" {
				res += `,"level":"` + tc.level + `"`
			}
			if tc.resultProp != "" {
				res += `,"properties":{"security-severity":` + tc.resultProp + `}`
			}
			res += `}`
			in := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` + rule + `]}},"results":[` + res + `]}]}`
			r := parseStr(t, in, Options{})
			if got := r.Findings[0].Severity; got != tc.want {
				t.Fatalf("severity = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMessage(t *testing.T) {
	loc := `"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]`
	driver := `{"name":"T","rules":[{"id":"R","shortDescription":{"text":" short "},"messageStrings":{"m1":{"text":"Found {0} in {1} ({2}) {0}"}}}],"globalMessageStrings":{"g":{"text":"global {0}"}}}`
	tests := []struct{ name, msg, want string }{
		{"text", `{"text":"  hello  \n"}`, "hello"},
		{"text wins over id", `{"text":"t","id":"m1"}`, "t"},
		{"id with args", `{"id":"m1","arguments":["a","b"]}`, "Found a in b ({2}) a"},
		{"global id", `{"id":"g","arguments":["z"]}`, "global z"},
		{"unknown id -> short", `{"id":"nope"}`, "short"},
		{"empty -> short", `{}`, "short"},
		{"whitespace -> short", `{"text":"   "}`, "short"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := `{"version":"2.1.0","runs":[{"tool":{"driver":` + driver + `},"results":[{` + loc + `,"message":` + tc.msg + `}]}]}`
			r := parseStr(t, in, Options{})
			if got := r.Findings[0].Message; got != tc.want {
				t.Fatalf("message = %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("rule id fallback", func(t *testing.T) {
		in := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":[{` + loc + `}]}]}`
		if got := parseStr(t, in, Options{}).Findings[0].Message; got != "R" {
			t.Fatalf("message = %q", got)
		}
	})
}

func TestTruncate(t *testing.T) {
	long := strings.Repeat("a", 9000)
	if got := truncate(long); len(got) != maxMessageBytes {
		t.Fatalf("len = %d", len(got))
	}
	if got := truncate("short"); got != "short" {
		t.Fatal(got)
	}
	// a 3-byte rune straddling the limit
	s := strings.Repeat("a", maxMessageBytes-1) + "€€"
	got := truncate(s)
	if !utf8.ValidString(got) || len(got) != maxMessageBytes-1 {
		t.Fatalf("len=%d valid=%v", len(got), utf8.ValidString(got))
	}
	// through Parse
	in := one(`{"ruleId":"R","message":{"text":"`+s+`"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}`, "")
	if m := parseStr(t, in, Options{}).Findings[0].Message; !utf8.ValidString(m) || len(m) > maxMessageBytes {
		t.Fatalf("bad message len %d", len(m))
	}
}

func TestPaths(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		root string
		want string // "" means skipped
	}{
		{"relative", "src/a.go", "", "src/a.go"},
		{"dot slash", "./src/a.go", "", "src/a.go"},
		{"dup slashes and dots", "src//./b/../a.go", "", "src/a.go"},
		{"backslashes", `src\sub\a.go`, "", "src/sub/a.go"},
		{"percent", "src/my%20file%23.go", "", "src/my file#.go"},
		{"file uri", "file:///repo/src/a.go", "/repo", "src/a.go"},
		{"file uri localhost", "file://localhost/repo/src/a.go", "/repo", "src/a.go"},
		{"FILE uri upper", "FILE:///repo/a.go", "/repo", "a.go"},
		{"abs path", "/repo/src/a.go", "/repo", "src/a.go"},
		{"abs path root trailing slash", "/repo/src/a.go", "/repo/", "src/a.go"},
		{"root slash", "/etc/a", "/", "etc/a"},
		{"windows file uri", "file:///C:/src/App/a.cs", "C:/src", "App/a.cs"},
		{"windows file uri backslash root", "file:///C:/src/App/a.cs", `C:\src`, "App/a.cs"},
		{"windows drive case", "file:///c:/src/App/a.cs", "C:/src", "App/a.cs"},
		{"windows backslash abs", `C:\src\App\a.cs`, "C:/src", "App/a.cs"},
		{"windows encoded colon", "file:///C%3A/src/a.cs", "C:/src", "a.cs"},
		{"traversal relative", "../etc/passwd", "", ""},
		{"traversal nested", "a/../../etc/passwd", "", ""},
		{"traversal encoded", "%2e%2e/%2e%2e/etc/passwd", "", ""},
		{"traversal backslash", `..\..\etc\passwd`, "", ""},
		{"traversal abs in root", "/repo/../etc/passwd", "/repo", ""},
		{"outside root", "/other/a.go", "/repo", ""},
		{"sibling prefix", "/repo2/a.go", "/repo", ""},
		{"abs without root", "/repo/a.go", "", ""},
		{"windows without root", "file:///C:/a.cs", "", ""},
		{"windows outside root", "file:///D:/a.cs", "C:/src", ""},
		{"drive relative", "C:foo.cs", "/repo", ""},
		{"root itself", "/repo", "/repo", ""},
		{"dot", ".", "", ""},
		{"dotdot", "..", "", ""},
		{"empty", "", "", ""},
		{"spaces", "   ", "", ""},
		{"http scheme", "https://example.com/a.go", "", ""},
		{"remote file host", "file://server/share/a.go", "", ""},
		{"unc", `//server/share/a.go`, "/server", ""},
		{"bad percent", "a%zz.go", "", ""},
		{"nul", "a%00.go", "", ""},
		{"newline", "a%0A.go", "", ""},
		{"encoded backslash", "a%5Cb.go", "", "a/b.go"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStr(t, one(resAt(tc.uri), ""), Options{Root: tc.root})
			if tc.want == "" {
				if len(r.Findings) != 0 || len(r.Skipped) != 1 || !strings.HasPrefix(r.Skipped[0].Reason, "location:") {
					t.Fatalf("want skip, got %+v", r)
				}
				return
			}
			if len(r.Findings) != 1 {
				t.Fatalf("skipped: %+v", r.Skipped)
			}
			if got := r.Findings[0].Location.Path; got != tc.want {
				t.Fatalf("path = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestURIBaseID(t *testing.T) {
	mk := func(base string, ref string) string {
		return one(`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"x/a.go"`+ref+`}}}]}`,
			`"originalUriBaseIds":`+base)
	}
	tests := []struct {
		name, base, ref, root, want, skip string
	}{
		{"absolute base", `{"SRC":{"uri":"file:///repo/"}}`, `,"uriBaseId":"SRC"`, "/repo", "x/a.go", ""},
		{"relative base", `{"SRC":{"uri":"sub/dir/"}}`, `,"uriBaseId":"SRC"`, "", "sub/dir/x/a.go", ""},
		{"chain", `{"A":{"uri":"pkg/","uriBaseId":"B"},"B":{"uri":"file:///repo/"}}`, `,"uriBaseId":"A"`, "/repo", "pkg/x/a.go", ""},
		{"unresolved id ignored", `{}`, `,"uriBaseId":"%SRCROOT%"`, "", "x/a.go", ""},
		{"empty base uri", `{"SRC":{"uri":""}}`, `,"uriBaseId":"SRC"`, "", "", "not a known scan-root id"},
		{"empty base object", `{"X":{}}`, `,"uriBaseId":"X"`, "", "", "not a known scan-root id"},
		{"empty base uri field", `{"X":{"uri":""}}`, `,"uriBaseId":"X"`, "", "", "not a known scan-root id"},
		{"empty base object is root when allowed", `{"%SRCROOT%":{}}`, `,"uriBaseId":"%SRCROOT%"`, "", "x/a.go", ""},
		{"chain ends at empty unlisted base", `{"A":{"uri":"pkg/","uriBaseId":"B"},"B":{"uri":""}}`, `,"uriBaseId":"A"`, "", "", "not a known scan-root id"},
		{"chain ends at empty allowed base", `{"A":{"uri":"pkg/","uriBaseId":"%SRCROOT%"},"%SRCROOT%":{}}`, `,"uriBaseId":"A"`, "", "pkg/x/a.go", ""},
		{"cycle", `{"A":{"uri":"p/","uriBaseId":"B"},"B":{"uri":"q/","uriBaseId":"A"}}`, `,"uriBaseId":"A"`, "", "", "cycle"},
		{"self cycle", `{"A":{"uri":"p/","uriBaseId":"A"}}`, `,"uriBaseId":"A"`, "", "", "cycle"},
		{"base outside root", `{"SRC":{"uri":"file:///other/"}}`, `,"uriBaseId":"SRC"`, "/repo", "", "outside"},
		{"base traversal", `{"SRC":{"uri":"../../"}}`, `,"uriBaseId":"SRC"`, "", "", "escapes"},
		{"bad base uri", `{"SRC":{"uri":"https://h/"}}`, `,"uriBaseId":"SRC"`, "", "", "scheme"},
		{"bad base chain", `{"A":{"uri":"p/","uriBaseId":"B"},"B":{"uri":"https://h/"}}`, `,"uriBaseId":"A"`, "", "", "scheme"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStr(t, mk(tc.base, tc.ref), Options{Root: tc.root})
			if tc.skip != "" {
				if len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, tc.skip) {
					t.Fatalf("want skip %q, got %+v / %+v", tc.skip, r.Skipped, r.Findings)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Location.Path != tc.want {
				t.Fatalf("got %+v skipped %+v", r.Findings, r.Skipped)
			}
		})
	}
}

func TestURIBaseIDRootList(t *testing.T) {
	mk := func(base, id string) string {
		return one(`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"x/a.go","uriBaseId":"`+id+`"}}}]}`,
			`"originalUriBaseIds":`+base)
	}
	tests := []struct {
		name, base, id string
		roots          []string
		want           string // "" means skipped
	}{
		{"custom root id empty entry", `{"X":{}}`, "X", []string{"X"}, "x/a.go"},
		{"empty root list skips default id", `{"%SRCROOT%":{}}`, "%SRCROOT%", []string{}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStr(t, mk(tc.base, tc.id), Options{RootBaseIDs: tc.roots})
			if tc.want == "" {
				if len(r.Findings) != 0 || len(r.Skipped) != 1 {
					t.Fatalf("want skip, got %+v / %+v", r.Findings, r.Skipped)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Location.Path != tc.want {
				t.Fatalf("got %+v skipped %+v", r.Findings, r.Skipped)
			}
		})
	}
}

func TestArtifactIndex(t *testing.T) {
	arts := `"artifacts":[{"location":{"uri":"one.go"}},{"location":{"uri":"two/","uriBaseId":"B"}},{}],"originalUriBaseIds":{"B":{"uri":"base/"}}`
	mk := func(al string) string {
		return one(`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":`+al+`}}]}`, arts)
	}
	tests := []struct{ name, al, want string }{
		{"index 0", `{"index":0}`, "one.go"},
		{"index with base", `{"index":1}`, "base/two"},
		{"matching uri", `{"uri":"one.go","index":0}`, "one.go"},
		{"artifact without location", `{"index":2}`, ""},
		{"negative index", `{"index":-1}`, ""},
		{"empty artifactLocation", `{}`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStr(t, mk(tc.al), Options{})
			if tc.want == "" {
				if len(r.Findings) != 0 || len(r.Skipped) != 1 {
					t.Fatalf("want skip: %+v", r)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Location.Path != tc.want {
				t.Fatalf("got %+v skipped %+v", r.Findings, r.Skipped)
			}
		})
	}
}

func TestNoLocation(t *testing.T) {
	tests := []struct{ name, loc, want string }{
		{"no locations key", ``, "no location"},
		{"empty locations", `"locations":[],`, "no location"},
		{"no physicalLocation", `"locations":[{}],`, "no physicalLocation"},
		{"no artifactLocation", `"locations":[{"physicalLocation":{}}],`, "no artifactLocation"},
	}
	for _, tc := range tests {
		r := parseStr(t, one(`{`+tc.loc+`"ruleId":"R","message":{"text":"m"}}`, ""), Options{})
		if len(r.Findings) != 0 || len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, tc.want) {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
}

func TestRegion(t *testing.T) {
	tests := []struct {
		name   string
		region string
		want   model.Location
	}{
		{"none", ``, model.Location{Path: "a.go"}},
		{"full", `{"startLine":3,"startColumn":4,"endLine":5,"endColumn":6}`, model.Location{Path: "a.go", StartLine: 3, StartColumn: 4, EndLine: 5, EndColumn: 6}},
		{"end line defaults", `{"startLine":3,"startColumn":4}`, model.Location{Path: "a.go", StartLine: 3, StartColumn: 4, EndLine: 3}},
		{"start line zero", `{"startLine":0,"startColumn":4,"endLine":9}`, model.Location{Path: "a.go"}},
		{"start line missing", `{"startColumn":4}`, model.Location{Path: "a.go"}},
		{"start line negative", `{"startLine":-2}`, model.Location{Path: "a.go"}},
		{"start line absurd", `{"startLine":10000001}`, model.Location{Path: "a.go"}},
		{"max allowed", `{"startLine":10000000}`, model.Location{Path: "a.go", StartLine: 10000000, EndLine: 10000000}},
		{"negative col", `{"startLine":2,"startColumn":-1,"endColumn":-4}`, model.Location{Path: "a.go", StartLine: 2, EndLine: 2}},
		{"absurd end", `{"startLine":2,"endLine":99999999999,"endColumn":1e30}`, model.Location{Path: "a.go", StartLine: 2, EndLine: 2}},
		{"end before start", `{"startLine":8,"endLine":3}`, model.Location{Path: "a.go", StartLine: 8, EndLine: 8}},
		{"float", `{"startLine":4.0}`, model.Location{Path: "a.go", StartLine: 4, EndLine: 4}},
		{"fraction", `{"startLine":4.5}`, model.Location{Path: "a.go"}},
		{"string", `{"startLine":"4"}`, model.Location{Path: "a.go"}},
		{"null", `{"startLine":null}`, model.Location{Path: "a.go"}},
		{"huge exponent", `{"startLine":1e999}`, model.Location{Path: "a.go"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reg := ""
			if tc.region != "" {
				reg = `,"region":` + tc.region
			}
			in := one(`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}`+reg+`}}]}`, "")
			r := parseStr(t, in, Options{})
			if len(r.Findings) != 1 {
				t.Fatalf("skipped: %+v", r.Skipped)
			}
			if got := r.Findings[0].Location; got != tc.want {
				t.Fatalf("location = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestFingerprints(t *testing.T) {
	tests := []struct {
		name, fp string
		want     map[string]string
	}{
		{"none", ``, nil},
		{"partial only", `"partialFingerprints":{"a":"1"},`, map[string]string{"a": "1"}},
		{"full only", `"fingerprints":{"b":"2"},`, map[string]string{"b": "2"}},
		{"partial wins", `"partialFingerprints":{"a":"P","c":"3"},"fingerprints":{"a":"F","b":"2"},`, map[string]string{"a": "P", "b": "2", "c": "3"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := one(`{`+tc.fp+`"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}`, "")
			got := parseStr(t, in, Options{}).Findings[0].Fingerprints
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestSuppressions(t *testing.T) {
	tests := []struct {
		name, sup string
		want      *model.Suppression
	}{
		{"none", ``, nil},
		{"empty", `"suppressions":[],`, nil},
		{"inSource", `"suppressions":[{"kind":"inSource","justification":"legacy"}],`, &model.Suppression{Kind: "inline", Reason: "legacy"}},
		{"external", `"suppressions":[{"kind":"external","justification":"triaged"}],`, &model.Suppression{Kind: "engine", Reason: "triaged"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := one(`{`+tc.sup+`"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}`, "")
			got := parseStr(t, in, Options{}).Findings[0].Suppressed
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestRelatedLocations(t *testing.T) {
	rel := func(uri, msg string) string {
		return fmt.Sprintf(`{"physicalLocation":{"artifactLocation":{"uri":%q},"region":{"startLine":2}},"message":{"text":%q}}`, uri, msg)
	}
	in := one(`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}],
	"relatedLocations":[`+rel("b.go", " first ")+`,`+rel("../evil", "bad")+`,{"message":{"text":"nophys"}},`+rel("c.go", "")+`]}`, "")
	got := parseStr(t, in, Options{}).Findings[0].SecondaryLocations
	want := []model.SecondaryLocation{
		{Location: model.Location{Path: "b.go", StartLine: 2, EndLine: 2}, Message: "first"},
		{Location: model.Location{Path: "c.go", StartLine: 2, EndLine: 2}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}

	var sb strings.Builder
	for i := 0; i < 60; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(rel(fmt.Sprintf("f%02d.go", i), "x"))
	}
	in = one(`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}],"relatedLocations":[`+sb.String()+`]}`, "")
	if n := len(parseStr(t, in, Options{}).Findings[0].SecondaryLocations); n != 50 {
		t.Fatalf("secondary = %d, want 50", n)
	}
}

func TestMultipleRunsAndSorting(t *testing.T) {
	res := func(rule, uri string, line int) string {
		return fmt.Sprintf(`{"ruleId":%q,"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":%q},"region":{"startLine":%d}}}]}`, rule, uri, line)
	}
	in := `{"version":"2.1.0","runs":[
	{"tool":{"driver":{"name":"B"}},"results":[` + res("r", "z.go", 1) + `,{"message":{"text":"x"}}]},
	{"tool":{"driver":{"name":"A"}},"results":[` + res("r", "a.go", 5) + `,` + res("r", "a.go", 2) + `]}]}`
	r := parseStr(t, in, Options{})
	var got []string
	for _, f := range r.Findings {
		got = append(got, fmt.Sprintf("%s:%s:%d", f.EngineID, f.Location.Path, f.Location.StartLine))
	}
	want := []string{"a:a.go:2", "a:a.go:5", "b:z.go:1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if len(r.Skipped) != 1 || r.Skipped[0].Run != 0 || r.Skipped[0].Index != 1 {
		t.Fatalf("skipped = %+v", r.Skipped)
	}
	// deterministic
	r2 := parseStr(t, in, Options{})
	if !reflect.DeepEqual(r, r2) {
		t.Fatal("not deterministic")
	}
}

func TestEmptyLog(t *testing.T) {
	r := parseStr(t, `{"version":"2.1.0"}`, Options{})
	if r.Findings == nil || len(r.Findings) != 0 {
		t.Fatalf("%+v", r)
	}
}

// --- real-tool-shaped fixtures ---

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFixtures(t *testing.T) {
	tests := []struct {
		file    string
		opt     Options
		want    []model.Finding
		skipped int
	}{
		{
			file: "ruff.sarif",
			opt:  Options{Root: "/work/repo"},
			want: []model.Finding{
				{EngineID: "ruff", EngineRuleID: "F401", Message: "`os` imported but unused", Severity: model.SeverityMajor,
					Location: model.Location{Path: "src/app/main.py", StartLine: 1, StartColumn: 8, EndLine: 1, EndColumn: 10}},
				{EngineID: "ruff", EngineRuleID: "E501", Message: "Line too long (120 > 88)", Severity: model.SeverityMajor,
					Location: model.Location{Path: "src/app/util.py", StartLine: 40, StartColumn: 89, EndLine: 40, EndColumn: 121}},
			},
		},
		{
			file: "eslint.sarif",
			opt:  Options{Root: "/work/repo"},
			want: []model.Finding{
				{EngineID: "eslint", EngineRuleID: "eqeqeq", Message: "Expected '===' and instead saw '=='.", Severity: model.SeverityMinor,
					Location: model.Location{Path: "web/src/a b.js", StartLine: 9, StartColumn: 10, EndLine: 9}},
				{EngineID: "eslint", EngineRuleID: "no-unused-vars", Message: "'x' is assigned a value but never used.", Severity: model.SeverityMajor,
					Location: model.Location{Path: "web/src/index.js", StartLine: 3, StartColumn: 7, EndLine: 3, EndColumn: 8}},
			},
		},
		{
			file: "gosec.sarif",
			want: []model.Finding{
				{EngineID: "gosec", EngineRuleID: "G401", Message: "Use of weak cryptographic primitive", Severity: model.SeverityMajor, Security: true,
					Location: model.Location{Path: "internal/crypto/hash.go", StartLine: 14, StartColumn: 9, EndLine: 14, EndColumn: 22}},
				{EngineID: "gosec", EngineRuleID: "G104", Message: "Errors unhandled", Severity: model.SeverityMinor, Security: true,
					Location: model.Location{Path: "internal/io/copy.go", StartLine: 27, StartColumn: 2, EndLine: 27, EndColumn: 30}},
			},
		},
		{
			file: "gitleaks.sarif",
			want: []model.Finding{
				{EngineID: "gitleaks", EngineRuleID: "generic-api-key", Message: "generic-api-key has detected secret for file config/settings.yaml.", Severity: model.SeverityMinor,
					Location: model.Location{Path: "config/settings.yaml", StartLine: 12, StartColumn: 3, EndLine: 12, EndColumn: 52},
					Fingerprints: map[string]string{
						"commitSha":     "0123456789abcdef0123456789abcdef01234567",
						"email":         "dev@example.com",
						"author":        "dev",
						"date":          "2024-01-02T03:04:05Z",
						"commitMessage": "add config",
					}},
			},
		},
		{
			file:    "roslyn.sarif",
			opt:     Options{Root: `C:\src`},
			skipped: 1, // C:/other is outside the root
			want: []model.Finding{
				{EngineID: "microsoft-r-visual-c-compiler", EngineRuleID: "CS0168", Message: "The variable 'e' is declared but never used", Severity: model.SeverityMinor,
					Location: model.Location{Path: "App/Program.cs", StartLine: 10, StartColumn: 20, EndLine: 10, EndColumn: 21}},
				{EngineID: "microsoft-r-visual-c-compiler", EngineRuleID: "CA1822", Message: "Member 'Run' does not access instance data and can be marked as static", Severity: model.SeverityInfo,
					Location:   model.Location{Path: "App/Service One.cs", StartLine: 22, StartColumn: 17, EndLine: 22, EndColumn: 20},
					Suppressed: &model.Suppression{Kind: "inline"}},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			r, err := Parse(bytes.NewReader(loadFixture(t, tc.file)), tc.opt)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Skipped) != tc.skipped {
				t.Fatalf("skipped = %+v", r.Skipped)
			}
			model.SortFindings(tc.want)
			if !reflect.DeepEqual(r.Findings, tc.want) {
				g, _ := json.MarshalIndent(r.Findings, "", " ")
				w, _ := json.MarshalIndent(tc.want, "", " ")
				t.Fatalf("got\n%s\nwant\n%s", g, w)
			}
		})
	}
}

// --- Write ---

func TestWriteRoundTrip(t *testing.T) {
	in := []model.Finding{
		{EngineID: "eng", EngineRuleID: "B2", Message: "second", Severity: model.SeverityBlocker, Security: true, // from security-severity
			Location:     model.Location{Path: "src/z file%.go", StartLine: 4, StartColumn: 1, EndLine: 6, EndColumn: 9},
			Fingerprints: map[string]string{"k": "v"}},
		{EngineID: "eng", EngineRuleID: "A1", Message: "first", Severity: model.SeverityCritical, Security: true,
			Location: model.Location{Path: "a.go"}, // file level
			SecondaryLocations: []model.SecondaryLocation{
				{Location: model.Location{Path: "b.go", StartLine: 2, EndLine: 2}, Message: "see"},
				{Location: model.Location{Path: "c.go"}},
			}},
		{EngineID: "eng", EngineRuleID: "A1", Message: "major", Severity: model.SeverityMajor,
			Location:   model.Location{Path: "a.go", StartLine: 1, EndLine: 1},
			Suppressed: &model.Suppression{Kind: "inline", Reason: "why"}},
		{EngineID: "eng", EngineRuleID: "C3", Message: "minor", Severity: model.SeverityMinor,
			Location:   model.Location{Path: "a.go", StartLine: 7, EndLine: 7},
			Suppressed: &model.Suppression{Kind: "engine"}},
		{EngineID: "eng", EngineRuleID: "C3", Message: "info", Severity: model.SeverityInfo,
			Location: model.Location{Path: "d/e.go", StartLine: 9, EndLine: 9}},
	}
	model.SortFindings(in)
	var buf bytes.Buffer
	if err := Write(&buf, Tool{Name: "Eng", Version: "1.2", InformationURI: "https://example.com"}, in); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// SARIF structure
	var generic map[string]any
	if err := json.Unmarshal(buf.Bytes(), &generic); err != nil {
		t.Fatal(err)
	}
	if generic["version"] != "2.1.0" || generic["$schema"] == "" {
		t.Fatalf("header: %v", generic)
	}
	run := generic["runs"].([]any)[0].(map[string]any)
	drv := run["tool"].(map[string]any)["driver"].(map[string]any)
	if drv["name"] != "Eng" || drv["version"] != "1.2" {
		t.Fatalf("driver: %v", drv)
	}
	var ids []string
	for _, r := range drv["rules"].([]any) {
		ids = append(ids, r.(map[string]any)["id"].(string))
	}
	if !reflect.DeepEqual(ids, []string{"A1", "B2", "C3"}) {
		t.Fatalf("rules = %v", ids)
	}
	if strings.Contains(out, `"startLine": 0`) {
		t.Fatal("region must be omitted for file-level findings")
	}

	r, err := Parse(strings.NewReader(out), Options{EngineID: "eng"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Skipped) != 0 {
		t.Fatalf("skipped: %+v", r.Skipped)
	}
	if !reflect.DeepEqual(r.Findings, in) {
		g, _ := json.MarshalIndent(r.Findings, "", " ")
		w, _ := json.MarshalIndent(in, "", " ")
		t.Fatalf("round trip mismatch\ngot\n%s\nwant\n%s", g, w)
	}
	// Engine id also comes back from the tool name.
	r, _ = Parse(strings.NewReader(out), Options{})
	if r.Findings[0].EngineID != "eng" {
		t.Fatalf("engine = %q", r.Findings[0].EngineID)
	}

	// Deterministic, and independent of input order.
	rev := make([]model.Finding, len(in))
	for i := range in {
		rev[len(in)-1-i] = in[i]
	}
	var buf2 bytes.Buffer
	if err := Write(&buf2, Tool{Name: "Eng", Version: "1.2", InformationURI: "https://example.com"}, rev); err != nil {
		t.Fatal(err)
	}
	if buf2.String() != out {
		t.Fatal("Write is not deterministic")
	}
}

func TestWriteEdgeCases(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, Tool{}, nil); err == nil {
		t.Fatal("empty tool name must fail")
	}
	buf.Reset()
	if err := Write(&buf, Tool{Name: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) || !strings.Contains(buf.String(), `"rules": []`) {
		t.Fatalf("empty arrays expected:\n%s", buf.String())
	}
	// a finding without a path has no location and does not panic
	buf.Reset()
	err := Write(&buf, Tool{Name: "x"}, []model.Finding{
		{EngineRuleID: "R", Message: "m", Severity: model.SeverityInfo,
			SecondaryLocations: []model.SecondaryLocation{{}}},
	})
	if err != nil || strings.Contains(buf.String(), "locations") {
		t.Fatalf("err=%v\n%s", err, buf.String())
	}
	for sev, want := range map[model.Severity]string{
		model.SeverityBlocker: "error", model.SeverityCritical: "error", model.SeverityMajor: "error",
		model.SeverityMinor: "warning", model.SeverityInfo: "note", "": "warning",
	} {
		if got := levelOf(sev); got != want {
			t.Errorf("levelOf(%q) = %q", sev, got)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("disk full") }

func TestWriteError(t *testing.T) {
	if err := Write(failWriter{}, Tool{Name: "x"}, nil); err == nil {
		t.Fatal("want error")
	}
}

// --- fuzz ---

func FuzzParse(f *testing.F) {
	entries, _ := filepath.Glob(filepath.Join("testdata", "*.sarif"))
	for _, e := range entries {
		if b, err := os.ReadFile(e); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(one(resAt(`..\..\etc\passwd`), "")))
	f.Add([]byte(one(resAt("file:///C:/repo/a.go"), "")))
	f.Add([]byte(one(resAt("%2e%2e/x"), `"originalUriBaseIds":{"A":{"uri":"p","uriBaseId":"A"}}`)))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, root := range []string{"", "/repo", `C:\repo`} {
			r, err := Parse(bytes.NewReader(data), Options{Root: root, MaxBytes: 1 << 20})
			if err != nil {
				return
			}
			check := func(p string) {
				if p == "" || strings.HasPrefix(p, "/") || hasDrive(p) || strings.Contains(p, `\`) {
					t.Fatalf("bad path %q", p)
				}
				for _, seg := range strings.Split(p, "/") {
					if seg == ".." || seg == "." || seg == "" {
						t.Fatalf("bad segment in path %q", p)
					}
				}
			}
			for _, fi := range r.Findings {
				check(fi.Location.Path)
				for _, s := range fi.SecondaryLocations {
					check(s.Path)
				}
				if len(fi.Message) > maxMessageBytes || !fi.Severity.Valid() {
					t.Fatalf("bad finding %+v", fi)
				}
			}
		}
	})
}

func TestSuppressionStatus(t *testing.T) {
	tests := []struct {
		name, sups string
		want       *model.Suppression
	}{
		{"accepted", `[{"kind":"external","status":"accepted","justification":"ok"}]`, &model.Suppression{Kind: "engine", Reason: "ok"}},
		{"rejected", `[{"kind":"inSource","status":"rejected"}]`, nil},
		{"underReview", `[{"kind":"external","status":"underReview"}]`, nil},
		{"rejected then accepted", `[{"kind":"external","status":"rejected"},{"kind":"inSource","status":"accepted","justification":"j"}]`, &model.Suppression{Kind: "inline", Reason: "j"}},
		{"rejected then no status", `[{"kind":"external","status":"rejected"},{"kind":"external"}]`, &model.Suppression{Kind: "engine"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := one(`{"suppressions":`+tc.sups+`,"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}`, "")
			got := parseStr(t, in, Options{}).Findings[0].Suppressed
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestSuppressionReasonTruncated(t *testing.T) {
	in := one(`{"suppressions":[{"kind":"external","justification":"`+strings.Repeat("j", maxMessageBytes+100)+`"}],"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}`, "")
	if got := len(parseStr(t, in, Options{}).Findings[0].Suppressed.Reason); got != maxMessageBytes {
		t.Fatalf("reason length %d, want %d", got, maxMessageBytes)
	}
}

func TestExpand(t *testing.T) {
	tests := []struct {
		tpl  string
		args []string
		want string
	}{
		{"", nil, ""},
		{"plain", nil, "plain"},
		{"a {0} b {1}", []string{"x", "y"}, "a x b y"},
		{"{0}{0}", []string{"x"}, "xx"},
		{"{1} kept", []string{"x"}, "{1} kept"},
		{"{99999999999999999999}", []string{"x"}, "{99999999999999999999}"},
		{"{0}", []string{"{0}"}, "{0}"}, // an argument is not expanded again
	}
	for _, tc := range tests {
		if got := expand(tc.tpl, tc.args); got != tc.want {
			t.Errorf("expand(%q, %q) = %q, want %q", tc.tpl, tc.args, got, tc.want)
		}
	}
}

// A template with many placeholders and a large argument must not be expanded
// beyond the message limit.
func TestExpandBounded(t *testing.T) {
	arg := strings.Repeat("A", 1<<20)
	tpl := strings.Repeat("{0}", 100_000)
	allocs := testing.AllocsPerRun(1, func() {
		if got := expand(tpl, []string{arg}); len(got) != maxMessageBytes {
			t.Fatalf("length %d, want %d", len(got), maxMessageBytes)
		}
	})
	if allocs > 100 {
		t.Fatalf("expand made %v allocations; it did not stop at the limit", allocs)
	}
	// The cut must not leave half a UTF-8 sequence.
	got := expand(strings.Repeat("é", maxMessageBytes), nil)
	if !utf8.ValidString(got) || len(got) > maxMessageBytes || len(got) < maxMessageBytes-1 {
		t.Fatalf("bad cut: valid=%v len=%d", utf8.ValidString(got), len(got))
	}
}

func TestRawPaths(t *testing.T) {
	// want "" means the result is skipped.
	cases := []struct{ name, uri, decoded, raw string }{
		{name: "encoded separator", uri: "a%2fb.txt", decoded: "a/b.txt", raw: "a%2fb.txt"},
		{name: "lone percent", uri: "100%.json", decoded: "", raw: "100%.json"},
		{name: "encoded space", uri: "a%20b", decoded: "a b", raw: "a%20b"},
		{name: "encoded dots", uri: "%2e%2e/x", decoded: "", raw: "%2e%2e/x"},
		{name: "surrounding space", uri: " a.txt ", decoded: "", raw: ""},
		{name: "backslash", uri: `d\\f.go`, decoded: "d/f.go", raw: `d\f.go`},
		{name: "traversal", uri: "../x", decoded: "", raw: ""},
		{name: "backslash traversal", uri: `..\\x`, decoded: "", raw: `..\x`},
		{name: "control character", uri: `a\u0001b`, decoded: "", raw: ""},
		{name: "outside root", uri: "/etc/passwd", decoded: "", raw: ""},
		{name: "inside root", uri: "/repo/p%41", decoded: "pA", raw: "p%41"},
		{name: "file scheme", uri: "file:x", decoded: "x", raw: "file:x"},
		{name: "other scheme", uri: "data:x", decoded: "", raw: "data:x"},
		{name: "drive-like name", uri: "c:x", decoded: "", raw: "c:x"},
		{name: "whitespace name", uri: " ", decoded: "", raw: ""},
	}
	for _, tc := range cases {
		for _, rawMode := range []bool{false, true} {
			want := tc.decoded
			if rawMode {
				want = tc.raw
				if runtime.GOOS == "windows" {
					switch tc.name {
					case "backslash", "backslash traversal":
						want = tc.decoded
					case "drive-like name":
						want = ""
					}
				}
			}
			t.Run(fmt.Sprintf("%s raw=%v", tc.name, rawMode), func(t *testing.T) {
				doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + tc.uri + `"},"region":{"startLine":1}}}]}]}]}`
				res, err := Parse(strings.NewReader(doc), Options{Root: "/repo", RawPaths: rawMode})
				if err != nil {
					t.Fatal(err)
				}
				got := ""
				if len(res.Findings) == 1 {
					got = res.Findings[0].Location.Path
				}
				if got != want {
					t.Fatalf("got %q want %q (skipped %v)", got, want, res.Skipped)
				}
			})
		}
	}
}

func TestParseLogicalLocation(t *testing.T) {
	const doc = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"trivy"}},"results":[
{"ruleId":"CVE-1","message":{"text":"a"},"locations":[{"logicalLocations":[{"fullyQualifiedName":"lodash@4.17.20","name":"lodash"}]}]},
{"ruleId":"CVE-2","message":{"text":"b"},"locations":[{"logicalLocations":[{"name":"express"}]}]},
{"ruleId":"CVE-3","message":{"text":"c"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go.sum"}},"logicalLocations":[{"fullyQualifiedName":7}]}]}
]}]}`
	r := parseStr(t, doc, Options{})
	if len(r.Findings) != 3 {
		t.Fatalf("got %d findings: %+v", len(r.Findings), r.Findings)
	}
	want := map[string]model.Location{
		"CVE-1": {Logical: "lodash@4.17.20"},
		"CVE-2": {Logical: "express"},
		"CVE-3": {Path: "go.sum"},
	}
	for _, f := range r.Findings {
		if f.Location != want[f.EngineRuleID] {
			t.Errorf("%s: location = %+v, want %+v", f.EngineRuleID, f.Location, want[f.EngineRuleID])
		}
	}
}
