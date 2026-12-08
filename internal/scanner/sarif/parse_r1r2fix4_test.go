package sarif

import (
	"fmt"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// f4Two is two extensions: E0 (guid G0) with rule R at 9.5, and E1 (guid G1) with rule R at 2.
const f4Two = `{"name":"E0","guid":"G0","rules":[{"id":"R","properties":{"security-severity":"9.5"}}]},` +
	`{"name":"E1","guid":"G1","rules":[{"id":"R","properties":{"security-severity":"2"}}]}`

// f4Res is a result at a.go whose rule reference is ref (a JSON object body).
func f4Res(ref string) string {
	return `{"rule":{` + ref + `},` + x3Loc + `}`
}

// f4Parse expects the document to parse with one finding, and returns its severity.
func f4Parse(t *testing.T, doc string) (string, model.Severity) {
	t.Helper()
	r := parseStr(t, doc, Options{})
	if len(r.Findings) != 1 || len(r.Skipped) != 0 {
		t.Fatalf("findings %+v skipped %+v", r.Findings, r.Skipped)
	}
	return r.Findings[0].EngineRuleID, r.Findings[0].Severity
}

func TestToolComponentConsistency(t *testing.T) {
	const blocker = model.SeverityBlocker
	// Index 0 is E0 (guid G0, rule R at 9.5). A matching guid and name keep it.
	for _, ref := range []string{`"index":0`, `"index":0,"guid":"G0"`, `"index":0,"name":"E0"`, `"index":0,"guid":"G0","name":"E0"`} {
		t.Run(ref, func(t *testing.T) {
			id, sev := f4Parse(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{`+ref+`}`)))
			if id != "R" || sev != blocker {
				t.Fatalf("rule %q severity %q, want R blocker (extension 0)", id, sev)
			}
		})
	}
	// A guid or name that is not extension 0's contradicts the index.
	for _, ref := range []string{`"index":0,"guid":"G1"`, `"index":0,"name":"E1"`, `"index":0,"guid":"G0","name":"E1"`} {
		t.Run("mismatch "+ref, func(t *testing.T) {
			wantErr(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{`+ref+`}`)), Options{}, "toolComponent index 0 has")
		})
	}
}

func TestToolComponentInvalidReference(t *testing.T) {
	for _, tc := range []struct{ name, ref string }{
		{"index -2", `"id":"R","toolComponent":{"index":-2,"name":"E0"}`},
		{"index -2 alone", `"id":"R","toolComponent":{"index":-2}`},
		{"empty toolComponent", `"id":"R","toolComponent":{}`},
		{"index -1 alone", `"id":"R","toolComponent":{"index":-1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(x3Doc("", f4Two, f4Res(tc.ref))), Options{})
			if err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestRuleIDConsistency(t *testing.T) {
	driver := `{"id":"A","properties":{"security-severity":"9.5"}},{"id":"B"}`
	for _, tc := range []struct {
		name, res string
		wantErr   bool
	}{
		{"ruleId A with rule.id B", `{"ruleId":"A","rule":{"id":"B"},` + x3Loc + `}`, true},
		{"ruleIndex 1 (B) with ruleId A", `{"ruleId":"A","ruleIndex":1,` + x3Loc + `}`, true},
		{"ruleIndex 0 (A) with ruleId A/sub", `{"ruleId":"A/sub","ruleIndex":0,` + x3Loc + `}`, false},
		{"ruleIndex 0 (A) with ruleId AB", `{"ruleId":"AB","ruleIndex":0,` + x3Loc + `}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` + driver + `]}},"results":[` + tc.res + `]}]}`
			if tc.wantErr {
				_, err := Parse(strings.NewReader(doc), Options{})
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			id, sev := f4Parse(t, doc)
			if id != "A/sub" || sev != model.SeverityBlocker {
				t.Fatalf("rule %q severity %q, want A/sub blocker (rule A's)", id, sev)
			}
		})
	}
}

func TestManyExtensionsByName(t *testing.T) {
	const n = 2000
	var exts, results strings.Builder
	for i := range n {
		if i > 0 {
			exts.WriteByte(',')
			results.WriteByte(',')
		}
		fmt.Fprintf(&exts, `{"name":"E%d","guid":"G%d","rules":[{"id":"R%d"}]}`, i, i, i)
		fmt.Fprintf(&results, `{"rule":{"id":"R%d","toolComponent":{"name":"E%d"}},%s}`, i, i, x3Loc)
	}
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"},"extensions":[` + exts.String() +
		`]},"results":[` + results.String() + `]}]}`
	r := parseStr(t, doc, Options{})
	if len(r.Findings) != n || len(r.Skipped) != 0 {
		t.Fatalf("findings %d skipped %d, want %d and 0", len(r.Findings), len(r.Skipped), n)
	}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		seen[f.EngineRuleID] = true
	}
	for i := range n {
		if !seen[fmt.Sprintf("R%d", i)] {
			t.Fatalf("rule R%d missing", i)
		}
	}
}

func TestFollowUpReferences(t *testing.T) {
	const blocker, major, minor = model.SeverityBlocker, model.SeverityMajor, model.SeverityMinor
	driverA := `{"id":"A","properties":{"security-severity":"9.5"}},{"id":"B"}`
	// A: no index, guid and name agree or conflict.
	t.Run("guid G0 + name of E1 fails", func(t *testing.T) {
		wantErr(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{"guid":"G0","name":"E1"}`)), Options{}, "guid \"G0\"", "not name \"E1\"")
	})
	t.Run("guid G0 + matching name passes", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{"guid":"G0","name":"E0"}`)))
		if id != "R" || sev != blocker {
			t.Fatalf("rule %q severity %q, want R blocker", id, sev)
		}
	})
	// C: hierarchical ids.
	t.Run("ruleId A/sub, no index, takes rule A", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(driverA, "", `{"ruleId":"A/sub",`+x3Loc+`}`))
		if id != "A/sub" || sev != blocker {
			t.Fatalf("rule %q severity %q, want A/sub blocker (rule A's)", id, sev)
		}
	})
	t.Run("ruleId A/b/c with only A takes rule A", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(driverA, "", `{"ruleId":"A/b/c",`+x3Loc+`}`))
		if id != "A/b/c" || sev != blocker {
			t.Fatalf("rule %q severity %q, want A/b/c blocker (rule A's)", id, sev)
		}
	})
	t.Run("ruleId A/sub with rules A and A/sub takes A/sub", func(t *testing.T) {
		rules := driverA + `,{"id":"A/sub","defaultConfiguration":{"level":"error"}}`
		id, sev := f4Parse(t, x3Doc(rules, "", `{"ruleId":"A/sub",`+x3Loc+`}`))
		if id != "A/sub" || sev != major {
			t.Fatalf("rule %q severity %q, want A/sub major", id, sev)
		}
	})
	t.Run("ruleId AB with only A has no rule metadata", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(driverA, "", `{"ruleId":"AB",`+x3Loc+`}`))
		if id != "AB" || sev != minor {
			t.Fatalf("rule %q severity %q, want AB minor (no rule)", id, sev)
		}
	})
	t.Run("ruleId A/b/c with rules A and A/b takes A/b, not A", func(t *testing.T) {
		rules := driverA + `,{"id":"A/b","properties":{"security-severity":"2.0"}}`
		id, sev := f4Parse(t, x3Doc(rules, "", `{"ruleId":"A/b/c",`+x3Loc+`}`))
		if id != "A/b/c" || sev != minor {
			t.Fatalf("rule %q severity %q, want A/b/c minor (rule A/b's)", id, sev)
		}
	})
	// A: ruleIndex and rule.index must agree.
	t.Run("ruleIndex 0 with rule.index 1 fails", func(t *testing.T) {
		_, err := Parse(strings.NewReader(x3Doc(driverA, "", `{"ruleIndex":0,"rule":{"index":1},`+x3Loc+`}`)), Options{})
		if err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("ruleIndex 0 with rule.index 0 passes", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(driverA, "", `{"ruleIndex":0,"rule":{"index":0},`+x3Loc+`}`))
		if id != "A" || sev != blocker {
			t.Fatalf("rule %q severity %q, want A blocker", id, sev)
		}
	})
}
