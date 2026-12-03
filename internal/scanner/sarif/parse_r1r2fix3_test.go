package sarif

import (
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// x3Loc is a primary location in a.go.
const x3Loc = `"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]`

// x3Ext is one extension (guid G1) whose rule R has security-severity 9.5.
const x3Ext = `{"name":"E","guid":"G1","rules":[{"id":"A"},{"id":"R","properties":{"security-severity":"9.5"}}]}`

// x3Doc is one run whose driver is named T with guid D and the given rules,
// with the given tool.extensions and results.
func x3Doc(rules, exts, results string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","guid":"D","rules":[` + rules + `]},"extensions":[` + exts + `]},"results":[` + results + `]}]}`
}

func TestExtensionRuleLookup(t *testing.T) {
	const blocker, critical, major, minor = model.SeverityBlocker, model.SeverityCritical, model.SeverityMajor, model.SeverityMinor
	driverD1 := `{"id":"D1","properties":{"security-severity":"8"}}`
	extLevel := `{"name":"E","guid":"G1","rules":[{"id":"L","defaultConfiguration":{"level":"error"}}]}`
	for _, tc := range []struct {
		name string
		doc  string
		id   string
		sev  model.Severity
	}{
		{"index and id", x3Doc("", x3Ext, `{"ruleId":"R","rule":{"id":"R","toolComponent":{"index":0}},`+x3Loc+`}`), "R", blocker},
		{"index and rule index", x3Doc("", x3Ext, `{"rule":{"index":1,"toolComponent":{"index":0}},`+x3Loc+`}`), "R", blocker},
		{"by name", x3Doc("", x3Ext, `{"rule":{"id":"R","toolComponent":{"name":"E"}},`+x3Loc+`}`), "R", blocker},
		{"by guid", x3Doc("", x3Ext, `{"rule":{"id":"R","toolComponent":{"guid":"G1"}},`+x3Loc+`}`), "R", blocker},
		{"negative index falls to name", x3Doc("", x3Ext, `{"rule":{"id":"R","toolComponent":{"index":-1,"name":"E"}},`+x3Loc+`}`), "R", blocker},
		{"driver by name", x3Doc(driverD1, x3Ext, `{"rule":{"id":"D1","toolComponent":{"name":"T"}},`+x3Loc+`}`), "D1", critical},
		{"driver by guid", x3Doc(driverD1, x3Ext, `{"rule":{"id":"D1","toolComponent":{"guid":"D"}},`+x3Loc+`}`), "D1", critical},
		{"no toolComponent, id only in extension", x3Doc("", x3Ext, `{"ruleId":"R",`+x3Loc+`}`), "R", minor},
		{"warning, result 2, extension 9.5", x3Doc("", x3Ext, `{"level":"warning","properties":{"security-severity":2},"rule":{"id":"R","toolComponent":{"index":0}},`+x3Loc+`}`), "R", blocker},
		{"extension default level error", x3Doc("", extLevel, `{"rule":{"id":"L","toolComponent":{"index":0}},`+x3Loc+`}`), "L", major},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStr(t, tc.doc, Options{})
			if len(r.Findings) != 1 || len(r.Skipped) != 0 {
				t.Fatalf("findings %+v skipped %+v", r.Findings, r.Skipped)
			}
			if got := r.Findings[0]; got.EngineRuleID != tc.id || got.Severity != tc.sev {
				t.Fatalf("rule %q severity %q, want rule %q severity %q", got.EngineRuleID, got.Severity, tc.id, tc.sev)
			}
		})
	}
}

func TestExtensionRuleErrors(t *testing.T) {
	res := `{"rule":{"id":"R","toolComponent":{"index":0}},` + x3Loc + `}`
	for _, tc := range []struct {
		name  string
		doc   string
		parts []string
	}{
		{"unused extension score 11", x3Doc("", `{"name":"E","rules":[{"id":"U","properties":{"security-severity":11}}]}`, ""), []string{"extension 0 rule 0", "security-severity"}},
		{"unused extension score abc", x3Doc("", `{"name":"E","rules":[{"id":"U","properties":{"security-severity":"abc"}}]}`, ""), []string{"extension 0 rule 0", "security-severity"}},
		{"unused extension level", x3Doc("", `{"name":"E","rules":[{"id":"U","defaultConfiguration":{"level":"loud"}}]}`, ""), []string{"extension 0 rule 0", "invalid level"}},
		{"index out of range", x3Doc("", x3Ext, `{"rule":{"id":"R","toolComponent":{"index":1}},`+x3Loc+`}`), []string{"out of range"}},
		{"ambiguous name", x3Doc("", x3Ext+`,{"name":"E","guid":"G2","rules":[]}`, `{"rule":{"id":"R","toolComponent":{"name":"E"}},`+x3Loc+`}`), []string{"name \"E\"", "matches 2"}},
		{"name shared by driver and extension", x3Doc("", `{"name":"T","guid":"G1","rules":[]}`, `{"rule":{"id":"R","toolComponent":{"name":"T"}},`+x3Loc+`}`), []string{"name \"T\"", "matches 2"}},
		{"guid matches none", x3Doc("", x3Ext, `{"rule":{"id":"R","toolComponent":{"guid":"nope"}},`+x3Loc+`}`), []string{"guid \"nope\"", "matches no tool component"}},
		{"name matches none", x3Doc("", x3Ext, `{"rule":{"id":"R","toolComponent":{"name":"nope"}},`+x3Loc+`}`), []string{"name \"nope\"", "matches no tool component"}},
		{"guid matches none, name matches one extension", x3Doc("", x3Ext, `{"rule":{"id":"R","toolComponent":{"guid":"nope","name":"E"}},`+x3Loc+`}`), []string{"guid \"nope\"", "matches no tool component"}},
		{"guid shared by two extensions", x3Doc("", x3Ext+`,{"name":"F","guid":"G1","rules":[]}`, `{"rule":{"id":"R","toolComponent":{"guid":"G1"}},`+x3Loc+`}`), []string{"guid \"G1\"", "matches 2"}},
		{"guid shared by driver and one extension", x3Doc("", `{"name":"F","guid":"D","rules":[]}`, `{"rule":{"id":"R","toolComponent":{"guid":"D"}},`+x3Loc+`}`), []string{"guid \"D\"", "matches 2"}},
		{"invalid reference is an error even when skipped", x3Doc("", x3Ext, `{"kind":"pass","rule":{"id":"R","toolComponent":{"index":9}},`+x3Loc+`}`), []string{"out of range"}},
		{"repeated rule key in extension", x3Doc("", `{"name":"E","rules":[{"id":"A","id":"B"}]}`, res), []string{"id"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.doc), Options{})
			if err == nil {
				t.Fatal("accepted")
			}
			for _, p := range tc.parts {
				if !strings.Contains(err.Error(), p) {
					t.Fatalf("error %q lacks %q", err, p)
				}
			}
		})
	}
}

func TestEmptyURIBaseEntryDiagnostic(t *testing.T) {
	res := `[{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"x.go","uriBaseId":"X"}}}]}]`
	empty := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"originalUriBaseIds":{"X":{}},"results":` + res + `}]}`
	absent := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":` + res + `}]}`
	for _, tc := range []struct{ name, doc, want string }{
		{"empty entry", empty, `uriBaseId "X" has an empty originalUriBaseIds entry and is not a known scan-root id`},
		{"absent entry", absent, `uriBaseId "X" has no originalUriBaseIds entry and is not a known scan-root id`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStr(t, tc.doc, Options{})
			if len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, tc.want) {
				t.Fatalf("skipped %+v, want reason %q", r.Skipped, tc.want)
			}
		})
	}
}
