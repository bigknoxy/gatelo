package sarif

import (
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// The hierarchical retry stops at the nearest existing parent. A duplicate id
// further up the hierarchy is never consulted, so it is not an ambiguity.
func TestDuplicateAncestorBeyondNearestParent(t *testing.T) {
	rules := r6DuplicateRules + `,{"id":"A/b","properties":{"security-severity":"9.5"}}`
	id, sev := f4Parse(t, x3Doc(rules, "", `{"ruleId":"A/b/c",`+x3Loc+`}`))
	if id != "A/b/c" || sev != model.SeverityBlocker {
		t.Fatalf("rule %q severity %q, want A/b/c blocker from nearest parent A/b", id, sev)
	}
}

// An id with an empty segment gets an exact lookup only, so a duplicate parent
// id is never consulted and is not an ambiguity either.
func TestEmptySegmentIDIgnoresDuplicateParent(t *testing.T) {
	id, sev := f4Parse(t, x3Doc(r6DuplicateRules, "", `{"ruleId":"A//x",`+x3Loc+`}`))
	if id != "A//x" || sev != model.SeverityMinor {
		t.Fatalf("rule %q severity %q, want A//x minor with no rule metadata", id, sev)
	}
}

// The ambiguity error reports how many rules share the id.
func TestTripleDuplicateRuleIDCount(t *testing.T) {
	rules := r6DuplicateRules + `,{"id":"A"}`
	wantErr(t, x3Doc(rules, "", `{"ruleId":"A",`+x3Loc+`}`), Options{}, "names 3 rules")
}

// Each tool component has its own id index: the same id in the driver and in
// an extension resolves to that component's rule, in either order.
func TestSameIDPerComponentInOneRun(t *testing.T) {
	driver := `{"id":"A","properties":{"security-severity":"2"}}`
	// A sits at a different position in each component, so an index shared
	// between them would pick the wrong rule.
	ext := `{"name":"E","guid":"G1","rules":[{"id":"Z"},{"id":"A","properties":{"security-severity":"9.5"}}]}`
	viaDriver := `{"ruleId":"A",` + x3Loc + `}`
	viaExt := `{"rule":{"id":"A","toolComponent":{"index":0}},` + x3Loc + `}`
	for _, tc := range []struct {
		name, results string
		want          []model.Severity
	}{
		{"driver then extension", viaDriver + "," + viaExt, []model.Severity{model.SeverityMinor, model.SeverityBlocker}},
		{"extension then driver", viaExt + "," + viaDriver, []model.Severity{model.SeverityBlocker, model.SeverityMinor}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := parseStr(t, x3Doc(driver, ext, tc.results), Options{})
			if len(r.Findings) != 2 || len(r.Skipped) != 0 {
				t.Fatalf("findings %+v skipped %+v", r.Findings, r.Skipped)
			}
			for i, w := range tc.want {
				if r.Findings[i].Severity != w {
					t.Errorf("finding %d severity %q, want %q", i, r.Findings[i].Severity, w)
				}
			}
		})
	}
}

// A descriptor id over the limit fails on its own, with a short result id.
func TestOverlongDescriptorIDAlone(t *testing.T) {
	long := strings.Repeat("a", maxRuleIDBytes+1)
	wantErr(t, x3Doc(`{"id":"`+long+`"}`, "", `{"ruleId":"short",`+x3Loc+`}`), Options{}, "longer than 1024 bytes")
	ok := strings.Repeat("a", maxRuleIDBytes)
	if _, err := Parse(strings.NewReader(x3Doc(`{"id":"`+ok+`"}`, "", `{"ruleId":"short",`+x3Loc+`}`)), Options{}); err != nil {
		t.Fatalf("descriptor id at the limit: %v", err)
	}
}
