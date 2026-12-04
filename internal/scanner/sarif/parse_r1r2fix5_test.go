package sarif

import (
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// r5Rules is rule A (security-severity 9.5) and rule B (no severity).
const r5Rules = `{"id":"A","properties":{"security-severity":"9.5"}},{"id":"B"}`

// Item 1: a rule index in range and a different id is accepted only as a
// hierarchical child of the indexed rule, and only when no exact rule exists.
func TestIndexPlusHierarchicalID(t *testing.T) {
	const blocker = model.SeverityBlocker
	t.Run("child of indexed rule, no exact rule, takes the indexed rule's severity", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(`{"id":"A","properties":{"security-severity":"9.5"}}`, "", `{"ruleId":"A/sub","ruleIndex":0,`+x3Loc+`}`))
		if id != "A/sub" || sev != blocker {
			t.Fatalf("rule %q severity %q, want A/sub blocker", id, sev)
		}
	})
	t.Run("exact A/sub exists elsewhere, index 0 fails", func(t *testing.T) {
		rules := `{"id":"A","properties":{"security-severity":"2"}},{"id":"A/sub","properties":{"security-severity":"9.5"}}`
		wantErr(t, x3Doc(rules, "", `{"ruleId":"A/sub","ruleIndex":0,`+x3Loc+`}`), Options{}, "rule index 0 is rule \"A\", but rule \"A/sub\" exists")
	})
	t.Run("same with rule.index fails", func(t *testing.T) {
		rules := `{"id":"A","properties":{"security-severity":"2"}},{"id":"A/sub","properties":{"security-severity":"9.5"}}`
		wantErr(t, x3Doc(rules, "", `{"ruleId":"A/sub","rule":{"index":0},`+x3Loc+`}`), Options{}, "but rule \"A/sub\" exists")
	})
	t.Run("id with empty segment must equal the indexed id, so A//x fails", func(t *testing.T) {
		wantErr(t, x3Doc(r5Rules, "", `{"ruleId":"A//x","ruleIndex":0,`+x3Loc+`}`), Options{}, "rule index 0 is rule \"A\", not rule \"A//x\"")
	})
}

// Item 2: bounded retry, and no retry for an id with an empty segment.
func TestBoundedRetry(t *testing.T) {
	const blocker = model.SeverityBlocker
	rule := `{"id":"A","properties":{"security-severity":"9.5"}}`
	t.Run("8 shortened ids reach A", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(rule, "", `{"ruleId":"A/1/2/3/4/5/6/7/8",`+x3Loc+`}`))
		if id != "A/1/2/3/4/5/6/7/8" || sev != blocker {
			t.Fatalf("rule %q severity %q, want blocker from A", id, sev)
		}
	})
	t.Run("9 shortened ids are past the bound, skipped as a failure", func(t *testing.T) {
		r := parseStr(t, x3Doc(rule, "", `{"ruleId":"A/1/2/3/4/5/6/7/8/9",`+x3Loc+`}`), Options{})
		if len(r.Findings) != 0 || len(r.Skipped) != 1 || !r.Skipped[0].Failure || !strings.Contains(r.Skipped[0].Reason, "nested too deeply") {
			t.Fatalf("findings %+v skipped %+v", r.Findings, r.Skipped)
		}
	})
	rules := `{"id":"A","properties":{"security-severity":"2"}},{"id":"A/","properties":{"security-severity":"9.5"}}`
	// Rule "A/" (9.5) exists beside "A" (2). An id with an empty segment gets
	// the exact lookup only: "A//B" must not retry down to "A/".
	for _, tc := range []struct {
		name, id string
		want     model.Severity
	}{
		{"A//B: no retry, so rule A/ is not reached", "A//B", model.SeverityMinor},
		{"A/: exact hit on rule A/", "A/", model.SeverityBlocker},
		{"/A: exact lookup only, no rule", "/A", model.SeverityMinor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, sev := f4Parse(t, x3Doc(rules, "", `{"ruleId":"`+tc.id+`",`+x3Loc+`}`))
			if sev != tc.want {
				t.Fatalf("severity %q, want %q", sev, tc.want)
			}
		})
	}
}

// Item 3: ruleId, rule.id and descriptor ids longer than maxRuleIDBytes fail.
func TestRuleIDLength(t *testing.T) {
	long := strings.Repeat("a", maxRuleIDBytes+1)
	t.Run("ruleId too long", func(t *testing.T) {
		wantErr(t, x3Doc(r5Rules, "", `{"ruleId":"`+long+`",`+x3Loc+`}`), Options{}, "longer than 1024 bytes")
	})
	t.Run("rule.id too long", func(t *testing.T) {
		wantErr(t, x3Doc(r5Rules, "", `{"rule":{"id":"`+long+`"},`+x3Loc+`}`), Options{}, "longer than 1024 bytes")
	})
	t.Run("descriptor id too long", func(t *testing.T) {
		wantErr(t, x3Doc(`{"id":"`+long+`"}`, "", `{"ruleId":"z",`+x3Loc+`}`), Options{}, "longer than 1024 bytes")
	})
	t.Run("exactly 1024 bytes is accepted", func(t *testing.T) {
		ok := strings.Repeat("a", maxRuleIDBytes)
		id, _ := f4Parse(t, x3Doc(`{"id":"`+ok+`"}`, "", `{"ruleId":"`+ok+`",`+x3Loc+`}`))
		if id != ok {
			t.Fatalf("rule id length %d, want %d", len(id), maxRuleIDBytes)
		}
	})
}

// Item 4: an explicit rule index past the end of the component fails. An id
// with no index that matches nothing is still allowed.
func TestOutOfRangeIndex(t *testing.T) {
	t.Run("ruleIndex 9 with 2 rules fails", func(t *testing.T) {
		wantErr(t, x3Doc(r5Rules, "", `{"ruleIndex":9,`+x3Loc+`}`), Options{}, "rule index 9 is out of range (2 rules)")
	})
	t.Run("rule.index 5 with 2 rules fails", func(t *testing.T) {
		wantErr(t, x3Doc(r5Rules, "", `{"rule":{"index":5},`+x3Loc+`}`), Options{}, "rule index 5 is out of range (2 rules)")
	})
	t.Run("unknown id with no index is a finding without rule metadata", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(r5Rules, "", `{"ruleId":"Z",`+x3Loc+`}`))
		if id != "Z" || sev != model.SeverityMinor {
			t.Fatalf("rule %q severity %q, want Z minor", id, sev)
		}
	})
}

// Item 5: an index below -1 fails. -1 is absent.
func TestNegativeIndex(t *testing.T) {
	t.Run("ruleIndex -2 fails", func(t *testing.T) {
		wantErr(t, x3Doc(r5Rules, "", `{"ruleIndex":-2,`+x3Loc+`}`), Options{}, "rule index -2 is below -1")
	})
	t.Run("rule.index -3 fails", func(t *testing.T) {
		wantErr(t, x3Doc(r5Rules, "", `{"rule":{"index":-3},`+x3Loc+`}`), Options{}, "rule index -3 is below -1")
	})
	t.Run("ruleIndex -1 is absent: rule.index 1 selects B", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(r5Rules, "", `{"ruleIndex":-1,"rule":{"index":1},`+x3Loc+`}`))
		if id != "B" || sev != model.SeverityMinor {
			t.Fatalf("rule %q severity %q, want B minor", id, sev)
		}
	})
}

// Item 6: a present guid or name must not be empty; null counts as absent.
func TestEmptyComponentIdentifier(t *testing.T) {
	const blocker = model.SeverityBlocker
	wantErr(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{"index":0,"guid":""}`)), Options{}, "guid is empty")
	wantErr(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{"index":0,"name":""}`)), Options{}, "name is empty")
	wantErr(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{"guid":""}`)), Options{}, "guid is empty")
	t.Run("null guid is absent: index 0 alone passes", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc("", f4Two, f4Res(`"id":"R","toolComponent":{"index":0,"guid":null}`)))
		if id != "R" || sev != blocker {
			t.Fatalf("rule %q severity %q, want R blocker", id, sev)
		}
	})
}
