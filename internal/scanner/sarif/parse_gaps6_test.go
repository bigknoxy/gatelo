package sarif

import (
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// Three driver rules sharing an id make an unindexed reference ambiguous, and
// the error names all of them.
func TestGaps6TripleDriverDuplicateRuleID(t *testing.T) {
	rules := r6DuplicateRules + `,{"id":"A"}`
	wantErr(t, x3Doc(rules, "", `{"ruleId":"A",`+x3Loc+`}`), Options{},
		`rule id "A" names 3 rules; a rule index is required`)
}

// The same ambiguity inside a single extension is reported the same way: the
// three rules live in the component the result selects.
func TestGaps6TripleExtensionDuplicateRuleID(t *testing.T) {
	ext := `{"name":"E","guid":"G","rules":[` + r6DuplicateRules + `,{"id":"A"}]}`
	res := `{"rule":{"id":"A","toolComponent":{"index":0}},` + x3Loc + `}`
	wantErr(t, x3Doc("", ext, res), Options{},
		`rule id "A" names 3 rules; a rule index is required`)
}

// Each component keeps its own id index: the same id "A" in the driver and in an
// extension resolves to that component's rule, so the two findings take the two
// components' own severities (driver error, extension note).
func TestGaps6SameIDDifferentComponentSeverity(t *testing.T) {
	driver := `{"id":"A","defaultConfiguration":{"level":"error"}}`
	ext := `{"name":"E","guid":"G","rules":[{"id":"A","defaultConfiguration":{"level":"note"}}]}`
	viaDriver := `{"ruleId":"A",` + x3Loc + `}`
	viaExt := `{"rule":{"id":"A","toolComponent":{"index":0}},` + x3Loc + `}`
	r := parseStr(t, x3Doc(driver, ext, viaDriver+","+viaExt), Options{})
	if len(r.Findings) != 2 || len(r.Skipped) != 0 {
		t.Fatalf("findings %+v skipped %+v", r.Findings, r.Skipped)
	}
	seen := map[model.Severity]bool{}
	for _, f := range r.Findings {
		seen[f.Severity] = true
	}
	if !seen[model.SeverityMajor] || !seen[model.SeverityInfo] {
		t.Fatalf("severities %v, want driver error (major) and extension note (info)", seen)
	}
	if len(seen) != 2 {
		t.Fatalf("severities %v, want exactly two distinct severities", seen)
	}
}

// Pinned: a driver rule whose id runs past the clip limit is irrelevant when the
// result names no rule; the finding is kept with no rule metadata and no error.
func TestGaps6OverlongDriverRuleIDUnreferenced(t *testing.T) {
	long := strings.Repeat("a", maxEchoBytes+1)
	rules := `{"id":"` + long + `","properties":{"security-severity":"2"}}`
	id, sev := f4Parse(t, x3Doc(rules, "", `{"ruleId":"Z",`+x3Loc+`}`))
	if id != "Z" || sev != model.SeverityMinor {
		t.Fatalf("rule %q severity %q, want Z minor with no rule metadata", id, sev)
	}
}
