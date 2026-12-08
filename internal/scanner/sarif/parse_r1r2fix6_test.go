package sarif

import (
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

const r6DuplicateRules = `{"id":"A","properties":{"security-severity":"2"}},{"id":"A","properties":{"security-severity":"9.5"}}`

func TestDuplicateRuleIDsRequireIndex(t *testing.T) {
	t.Run("id only is ambiguous", func(t *testing.T) {
		wantErr(t, x3Doc(r6DuplicateRules, "", `{"ruleId":"A",`+x3Loc+`}`), Options{}, `rule id "A" names 2 rules; a rule index is required`)
	})
	t.Run("ruleIndex 1 selects blocker", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(r6DuplicateRules, "", `{"ruleId":"A","ruleIndex":1,`+x3Loc+`}`))
		if id != "A" || sev != model.SeverityBlocker {
			t.Fatalf("rule %q severity %q, want A blocker", id, sev)
		}
	})
	t.Run("ruleIndex 0 selects minor", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(r6DuplicateRules, "", `{"ruleId":"A","ruleIndex":0,`+x3Loc+`}`))
		if id != "A" || sev != model.SeverityMinor {
			t.Fatalf("rule %q severity %q, want A minor", id, sev)
		}
	})
	t.Run("unreferenced duplicate ids are allowed", func(t *testing.T) {
		id, sev := f4Parse(t, x3Doc(r6DuplicateRules+`,{"id":"B"}`, "", `{"ruleId":"B",`+x3Loc+`}`))
		if id != "B" || sev != model.SeverityMinor {
			t.Fatalf("rule %q severity %q, want B minor", id, sev)
		}
	})
	t.Run("duplicate shortened id is ambiguous", func(t *testing.T) {
		wantErr(t, x3Doc(r6DuplicateRules, "", `{"ruleId":"A/sub",`+x3Loc+`}`), Options{}, `rule id "A" names 2 rules; a rule index is required`)
	})
	t.Run("exact id prevents retry into duplicate parent", func(t *testing.T) {
		rules := r6DuplicateRules + `,{"id":"A/sub","properties":{"security-severity":"9.5"}}`
		id, sev := f4Parse(t, x3Doc(rules, "", `{"ruleId":"A/sub",`+x3Loc+`}`))
		if id != "A/sub" || sev != model.SeverityBlocker {
			t.Fatalf("rule %q severity %q, want exact A/sub blocker", id, sev)
		}
	})
	t.Run("duplicate reference on skipped result still errors", func(t *testing.T) {
		wantErr(t, x3Doc(r6DuplicateRules, "", `{"kind":"pass","ruleId":"A",`+x3Loc+`}`), Options{}, `rule id "A" names 2 rules; a rule index is required`)
	})
}

func TestDuplicateRuleIDsInSelectedExtension(t *testing.T) {
	ext := `{"name":"E","guid":"G","rules":[` + r6DuplicateRules + `]}`
	t.Run("selected extension duplicate is ambiguous", func(t *testing.T) {
		res := `{"rule":{"id":"A","toolComponent":{"index":0}},` + x3Loc + `}`
		wantErr(t, x3Doc("", ext, res), Options{}, `rule id "A" names 2 rules; a rule index is required`)
	})
	t.Run("driver reference ignores extension duplicates", func(t *testing.T) {
		driver := `{"id":"B","properties":{"security-severity":"9.5"}}`
		res := `{"ruleId":"B",` + x3Loc + `}`
		id, sev := f4Parse(t, x3Doc(driver, ext, res))
		if id != "B" || sev != model.SeverityBlocker {
			t.Fatalf("rule %q severity %q, want driver B blocker", id, sev)
		}
	})
}

func TestEmptyToolComponentIdentifiersWithoutIndex(t *testing.T) {
	for _, field := range []string{"name", "guid"} {
		t.Run(field, func(t *testing.T) {
			ref := `"id":"R","toolComponent":{"` + field + `":""}`
			wantErr(t, x3Doc("", f4Two, f4Res(ref)), Options{}, field+" is empty")
		})
	}
}

func TestRuleIDByteLengthBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, resultRef string
		withDescriptor  bool
	}{
		{"ruleId", `"ruleId":%s`, false},
		{"rule.id", `"rule":{"id":%s}`, false},
		{"descriptor id", `"ruleId":%s`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, n := range []int{maxRuleIDBytes, maxRuleIDBytes + 1} {
				id := strings.Repeat("a", n)
				ref := strings.Replace(tc.resultRef, "%s", `"`+id+`"`, 1)
				rules := ""
				if tc.withDescriptor {
					rules = `{"id":"` + id + `"}`
				}
				doc := x3Doc(rules, "", `{`+ref+`,`+x3Loc+`}`)
				if n == maxRuleIDBytes {
					if _, err := Parse(strings.NewReader(doc), Options{}); err != nil {
						t.Fatalf("%s at %d bytes: %v", tc.name, n, err)
					}
				} else {
					wantErr(t, doc, Options{}, "longer than 1024 bytes")
				}
			}
		})
	}
}

func TestRuleIDByteCountingForMultibyteIDs(t *testing.T) {
	for _, tc := range []struct {
		name, resultRef string
		withDescriptor  bool
	}{
		{"ruleId", `"ruleId":%s`, false},
		{"rule.id", `"rule":{"id":%s}`, false},
		{"descriptor id", `"ruleId":%s`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, n := range []int{341, 342} {
				id := strings.Repeat("界", n)
				ref := strings.Replace(tc.resultRef, "%s", `"`+id+`"`, 1)
				rules := ""
				if tc.withDescriptor {
					rules = `{"id":"` + id + `"}`
				}
				doc := x3Doc(rules, "", `{`+ref+`,`+x3Loc+`}`)
				if n == 341 {
					if _, err := Parse(strings.NewReader(doc), Options{}); err != nil {
						t.Fatalf("341 three-byte runes (1023 bytes) should pass: %v", err)
					}
				} else {
					wantErr(t, doc, Options{}, "longer than 1024 bytes")
				}
			}
		})
	}
}

func TestResultAndRuleSecuritySeverityBothRaise(t *testing.T) {
	for _, tc := range []struct {
		name, resultScore, ruleScore string
	}{
		{"result score raises lower rule score", "9.5", "2"},
		{"rule score raises lower result score", "2", "9.5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := `{"id":"A","properties":{"security-severity":"` + tc.ruleScore + `"}}`
			res := `{"ruleId":"A","properties":{"security-severity":"` + tc.resultScore + `",` + `"ignored":true},` + x3Loc + `}`
			id, sev := f4Parse(t, x3Doc(rules, "", res))
			if id != "A" || sev != model.SeverityBlocker {
				t.Fatalf("rule %q severity %q, want A blocker", id, sev)
			}
		})
	}
}
