package sarif

import (
	"strconv"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

func TestRuleLookupIsLinear(t *testing.T) {
	const n = 20000
	rn := &run{Tool: &tool{Driver: &driver{}}}
	for i := range n {
		rn.Tool.Driver.Rules = append(rn.Tool.Driver.Rules, rule{ID: "r" + strconv.Itoa(i)})
	}
	r := &result{RuleID: "nothing"}
	for range n {
		if findRule(rn, r) != nil {
			t.Fatal("matched an unknown rule id")
		}
	}
	// One pass to build the index and one step per lookup.
	if rn.ruleSteps > 2*n {
		t.Fatalf("%d rules examined for %d lookups over %d rules", rn.ruleSteps, n, n)
	}
}

func TestRuleLookupFirstMatch(t *testing.T) {
	rn := &run{Tool: &tool{Driver: &driver{}}}
	rn.Tool.Driver.Rules = []rule{{ID: "a"}, {ID: "d"}, {ID: ""}, {ID: "d"}}
	idx := func(i int) *int { return &i }
	for _, tc := range []struct {
		name string
		r    result
		want int // -1: no rule
	}{
		{"by id, duplicate is ambiguous", result{RuleID: "d"}, -1},
		{"by index", result{RuleID: "d", RuleIndex: idx(3)}, 3},
		{"by index only", result{RuleIndex: idx(2)}, 2},
		{"index disagrees with id", result{RuleID: "d", RuleIndex: idx(0)}, -1}, // a parse error; see checkReference
		{"index out of range", result{RuleID: "d", RuleIndex: idx(9)}, -1},      // a parse error (r1r2fix5); see checkReference
		{"rule object duplicate is ambiguous", result{Rule: &ruleRef{ID: "d"}}, -1},
		{"unknown", result{RuleID: "z"}, -1},
		{"nothing", result{}, -1},
	} {
		for range 2 { // before and after the index exists
			got := findRule(rn, &tc.r)
			if tc.want < 0 && got != nil || tc.want >= 0 && got != &rn.Tool.Driver.Rules[tc.want] {
				t.Errorf("%s: got %+v, want index %d", tc.name, got, tc.want)
			}
		}
	}
}

const aLoc = `"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]`

func ruled(rules, results string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` + rules + `]}},"results":[` + results + `]}]}`
}

func TestLevelMustBeExact(t *testing.T) {
	good := `{"ruleId":"R",` + aLoc + `}`
	for _, bad := range []string{`"ERROR"`, `"Error"`, `""`, `" error"`, `"fatal"`, `5`, `true`, `{}`, `["error"]`} {
		t.Run(bad, func(t *testing.T) {
			res := `{"ruleId":"R","level":` + bad + `,` + aLoc + `}`
			wantErr(t, ruled("", good+","+res), Options{}, "run 0: result 1:", "invalid level")
			// A result that is skipped anyway is checked too.
			skipped := `{"ruleId":"R","kind":"pass","level":` + bad + `}`
			wantErr(t, ruled("", skipped), Options{}, "run 0: result 0:", "invalid level")
			// So is a rule no result refers to.
			rules := `{"id":"R"},{"id":"S","defaultConfiguration":{"level":` + bad + `}}`
			wantErr(t, ruled(rules, good), Options{}, "run 0: rule 1:", "defaultConfiguration", "invalid level")
			note := notifDoc(`{"toolExecutionNotifications":[{},{"level":` + bad + `}]}`)
			wantErr(t, note, Options{Invocations: true}, "run 0:", "invocation 0:", "notification 1:")
		})
	}
	for level, want := range map[string]model.Severity{
		`"none"`: model.SeverityInfo, `"note"`: model.SeverityInfo, `"warning"`: model.SeverityMinor,
		`"error"`: model.SeverityMajor, `null`: model.SeverityMajor, // null is absent: the rule default applies
	} {
		rules := `{"id":"R","defaultConfiguration":{"level":"error"}}`
		res := parseStr(t, ruled(rules, `{"ruleId":"R","level":`+level+`,`+aLoc+`}`), Options{})
		if got := res.Findings[0].Severity; got != want {
			t.Errorf("level %s: severity %q, want %q", level, got, want)
		}
		if lv := res.Origins[0].Level; lv != strings.Trim(strings.Replace(level, "null", "", 1), `"`) || res.Origins[0].RuleLevel != "error" {
			t.Errorf("level %s: origin %+v", level, res.Origins[0])
		}
	}
}

func TestSecuritySeverityNeverLowers(t *testing.T) {
	for _, tc := range []struct {
		name, level, ruleLevel, sec, ruleSec string
		want                                 model.Severity
	}{
		{"result sec below error", "error", "", `"1.0"`, "", model.SeverityMajor},
		{"rule sec below error", "error", "", "", `"1.0"`, model.SeverityMajor},
		{"below rule default", "", "error", `2`, "", model.SeverityMajor},
		{"raises note", "note", "", `"9.8"`, "", model.SeverityBlocker},
		{"raises default", "", "", "", `7.5`, model.SeverityCritical},
		{"ten", "none", "", `10`, "", model.SeverityBlocker},
		{"zero keeps level", "note", "", `0`, "", model.SeverityInfo},
		{"padded string", "note", "", `" 7.5 "`, "", model.SeverityCritical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rl := `{"id":"R"`
			if tc.ruleLevel != "" {
				rl += `,"defaultConfiguration":{"level":"` + tc.ruleLevel + `"}`
			}
			if tc.ruleSec != "" {
				rl += `,"properties":{"security-severity":` + tc.ruleSec + `}`
			}
			rl += "}"
			res := `{"ruleId":"R",` + aLoc
			if tc.level != "" {
				res += `,"level":"` + tc.level + `"`
			}
			if tc.sec != "" {
				res += `,"properties":{"security-severity":` + tc.sec + `}`
			}
			res += "}"
			if got := parseStr(t, ruled(rl, res), Options{}).Findings[0].Severity; got != tc.want {
				t.Fatalf("severity = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSecuritySeverityInvalid(t *testing.T) {
	for _, bad := range []string{`"high"`, `""`, `true`, `null`, `{}`, `[9]`, `-1`, `"-0.1"`, `10.1`, `"11"`, `"Inf"`, `"NaN"`, `1e400`, `"1e400"`} {
		t.Run(bad, func(t *testing.T) {
			prop := `"properties":{"security-severity":` + bad + `}`
			good := `{"ruleId":"R",` + aLoc + `}`
			res := `{"ruleId":"R",` + prop + `,` + aLoc + `}`
			wantErr(t, ruled("", good+","+res), Options{}, "run 0: result 1:", "security-severity")
			wantErr(t, ruled(`{"id":"R"},{"id":"S",`+prop+`}`, good), Options{}, "run 0: rule 1:", "security-severity")
		})
	}
}

func TestUnresolvedURIBaseID(t *testing.T) {
	al := func(base string) string {
		return `{"physicalLocation":{"artifactLocation":{"uri":"x.go","uriBaseId":"` + base + `"}}}`
	}
	primary := func(base, extra string) string {
		return one(`{"ruleId":"R","locations":[`+al(base)+`]}`, extra)
	}
	skipped := func(t *testing.T, doc string, opt Options) {
		t.Helper()
		r := parseStr(t, doc, opt)
		if len(r.Findings) != 0 || len(r.Skipped) != 1 || !strings.Contains(r.Skipped[0].Reason, "no originalUriBaseIds entry") {
			t.Fatalf("findings %+v skipped %+v", r.Findings, r.Skipped)
		}
	}
	accepted := func(t *testing.T, doc string, opt Options) {
		t.Helper()
		r := parseStr(t, doc, opt)
		if len(r.Findings) != 1 || r.Findings[0].Location.Path != "x.go" {
			t.Fatalf("findings %+v skipped %+v", r.Findings, r.Skipped)
		}
	}
	t.Run("primary", func(t *testing.T) { skipped(t, primary("ELSEWHERE", ""), Options{}) })
	t.Run("case matters", func(t *testing.T) { skipped(t, primary("%srcroot%", ""), Options{}) })
	t.Run("default list", func(t *testing.T) {
		for _, id := range []string{"%SRCROOT%", "SRCROOT", "ROOTPATH", "PROJECTROOT"} {
			accepted(t, primary(id, ""), Options{})
		}
	})
	t.Run("custom list replaces default", func(t *testing.T) {
		opt := Options{RootBaseIDs: []string{"MINE"}}
		accepted(t, primary("MINE", ""), opt)
		skipped(t, primary("%SRCROOT%", ""), opt)
		skipped(t, primary("%SRCROOT%", ""), Options{RootBaseIDs: []string{}})
	})
	t.Run("chain", func(t *testing.T) {
		skipped(t, primary("A", `"originalUriBaseIds":{"A":{"uri":"p/","uriBaseId":"B"}}`), Options{})
		r := parseStr(t, primary("A", `"originalUriBaseIds":{"A":{"uri":"p/","uriBaseId":"SRCROOT"}}`), Options{})
		if len(r.Findings) != 1 || r.Findings[0].Location.Path != "p/x.go" {
			t.Fatalf("%+v %+v", r.Findings, r.Skipped)
		}
	})
	t.Run("through artifact index", func(t *testing.T) {
		doc := one(`{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"index":0}}}]}`,
			`"artifacts":[{"location":{"uri":"x.go","uriBaseId":"ELSEWHERE"}}]`)
		skipped(t, doc, Options{})
	})
	t.Run("related", func(t *testing.T) {
		r := parseStr(t, one(`{"ruleId":"R",`+aLoc+`,"relatedLocations":[`+al("ELSEWHERE")+`,`+al("SRCROOT")+`]}`, ""), Options{})
		if len(r.Findings) != 1 || r.DroppedSecondaryLocations != 1 || len(r.Findings[0].SecondaryLocations) != 1 {
			t.Fatalf("dropped %d findings %+v", r.DroppedSecondaryLocations, r.Findings)
		}
	})
	t.Run("notification", func(t *testing.T) {
		doc := notifDoc(`{"toolExecutionNotifications":[{"level":"error","locations":[` + al("ELSEWHERE") + `]}]}`)
		wantErr(t, doc, Options{Invocations: true}, "notification 0:", "path:", "no originalUriBaseIds entry")
	})
}
