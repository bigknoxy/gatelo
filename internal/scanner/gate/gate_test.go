package gate

import (
	"strings"
	"testing"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/model"
)

func fnd(sev model.Severity, isNew bool) model.Finding {
	return model.Finding{Severity: sev, IsNewCode: isNew}
}

func fc(path string, lines map[int]int) *model.FileCoverage {
	return &model.FileCoverage{Path: path, Lines: lines}
}

func TestFindingsMetrics(t *testing.T) {
	suppressed := fnd(model.SeverityBlocker, true)
	suppressed.Suppressed = &model.Suppression{Kind: "inline"}
	fs := []model.Finding{
		fnd(model.SeverityBlocker, true),
		fnd(model.SeverityCritical, false),
		fnd(model.SeverityMajor, true),
		fnd(model.SeverityMinor, true),
		fnd(model.SeverityInfo, false),
		fnd("", true),       // unknown severity counts as major
		fnd("bogus", false), // likewise
		suppressed,          // never counted
	}
	tests := []struct {
		name   string
		metric string
		sev    string
		thr    float64
		want   float64
		status string
	}{
		{"findings info", "findings", "info", 100, 7, StatusOK},
		{"findings major", "findings", "major", 100, 5, StatusOK},
		{"findings critical", "findings", "critical", 100, 2, StatusOK},
		{"findings blocker", "findings", "blocker", 100, 1, StatusOK},
		{"findings minor", "findings", "minor", 100, 6, StatusOK},
		{"new info", "new_findings", "info", 100, 4, StatusOK},
		{"new major", "new_findings", "major", 100, 3, StatusOK}, // blocker, major, unknown
		{"new blocker", "new_findings", "blocker", 100, 1, StatusOK},
		{"at threshold passes", "findings", "major", 5, 5, StatusOK},
		{"over threshold fails", "findings", "major", 4, 5, StatusFailed},
		{"empty severity means info", "findings", "", 100, 7, StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Evaluate([]config.Condition{{Metric: tc.metric, MinSeverity: tc.sev, Op: "gt", Threshold: tc.thr}}, Input{Findings: fs})
			c := r.Conditions[0]
			if c.Value != tc.want || c.Status != tc.status {
				t.Fatalf("got %v %s (%s), want %v %s", c.Value, c.Status, c.Detail, tc.want, tc.status)
			}
			wantRes := Passed
			if tc.status == StatusFailed {
				wantRes = Failed
			}
			if r.Status != wantRes {
				t.Fatalf("result status %s", r.Status)
			}
		})
	}
}

func TestUnknownSeverityCountsAsMajor(t *testing.T) {
	in := Input{Findings: []model.Finding{fnd("", false)}}
	maj := Evaluate([]config.Condition{{Metric: "findings", MinSeverity: "major", Op: "gt"}}, in)
	crit := Evaluate([]config.Condition{{Metric: "findings", MinSeverity: "critical", Op: "gt"}}, in)
	if maj.Conditions[0].Value != 1 || crit.Conditions[0].Value != 0 {
		t.Fatalf("major=%v critical=%v", maj.Conditions[0].Value, crit.Conditions[0].Value)
	}
}

func TestFindingsDetail(t *testing.T) {
	one := Evaluate([]config.Condition{{Metric: "new_findings", MinSeverity: "major", Op: "gt", Threshold: 0}},
		Input{Findings: []model.Finding{fnd(model.SeverityBlocker, true)}})
	if got := one.Conditions[0].Detail; got != "1 new finding at major or above (threshold 0)" {
		t.Error(got)
	}
	three := Evaluate([]config.Condition{{Metric: "new_findings", MinSeverity: "major", Op: "gt", Threshold: 0}},
		Input{Findings: []model.Finding{fnd("major", true), fnd("major", true), fnd("major", true)}})
	if got := three.Conditions[0].Detail; got != "3 new findings at major or above (threshold 0)" {
		t.Error(got)
	}
}

func TestEmptyInputs(t *testing.T) {
	r := Evaluate(nil, Input{})
	if r.Status != Passed || len(r.Conditions) != 0 {
		t.Fatalf("%+v", r)
	}
	r = Evaluate(config.DefaultGate(), Input{})
	if r.Status != Passed {
		t.Fatalf("no findings and no data must pass: %+v", r)
	}
	if r.Conditions[0].Status != StatusOK || r.Conditions[0].Value != 0 || r.Conditions[1].Status != StatusNoData {
		t.Fatalf("%+v", r.Conditions)
	}
}

func TestCoverage(t *testing.T) {
	cov := model.Coverage{
		"a.go": fc("a.go", map[int]int{1: 1, 2: 0, 3: 5, 4: 0}),
		"b.go": fc("b.go", map[int]int{1: 2, 2: 2}),
		"nil":  nil,
	}
	newLines := model.LineSet{}
	newLines.Add("a.go", 1)
	newLines.Add("a.go", 2)
	newLines.Add("a.go", 99) // not coverable
	newLines.Add("zzz.go", 1)

	cond := func(m string, thr float64) []config.Condition {
		return []config.Condition{{Metric: m, Op: "lt", Threshold: thr}}
	}
	tests := []struct {
		name   string
		conds  []config.Condition
		in     model.Coverage
		lines  model.LineSet
		status string
		value  float64
	}{
		{"overall 4/6 = 66.6 fails 70", cond("line_coverage", 70), cov, nil, StatusFailed, 66.6},
		{"overall at exactly threshold passes", cond("line_coverage", 100*4.0/6), cov, nil, StatusOK, 66.6},
		{"overall passes", cond("line_coverage", 60), cov, nil, StatusOK, 66.6},
		{"threshold 0 never fails", cond("line_coverage", 0), cov, nil, StatusOK, 66.6},
		{"new 1/2 = 50", cond("new_line_coverage", 50), cov, newLines, StatusOK, 50},
		{"new 1/2 fails 51", cond("new_line_coverage", 51), cov, newLines, StatusFailed, 50},
		{"nil coverage", cond("line_coverage", 80), nil, nil, StatusNoData, 0},
		{"nil coverage new", cond("new_line_coverage", 80), nil, newLines, StatusNoData, 0},
		{"nil new lines", cond("new_line_coverage", 80), cov, nil, StatusNoData, 0},
		{"no changed line coverable", cond("new_line_coverage", 80), cov, model.LineSet{"a.go": {50: {}}}, StatusNoData, 0},
		{"empty new set", cond("new_line_coverage", 80), cov, model.LineSet{}, StatusNoData, 0},
		{"zero coverable lines", cond("line_coverage", 80), model.Coverage{"a": fc("a", nil)}, nil, StatusNoData, 0},
		{"empty coverage", cond("line_coverage", 80), model.Coverage{}, nil, StatusNoData, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Evaluate(tc.conds, Input{Coverage: tc.in, NewLines: tc.lines})
			c := r.Conditions[0]
			if c.Status != tc.status || (tc.status != StatusNoData && c.Value != tc.value) {
				t.Fatalf("got %s %v (%s), want %s %v", c.Status, c.Value, c.Detail, tc.status, tc.value)
			}
			if tc.status == StatusNoData && r.Status != Passed {
				t.Fatal("no_data must not fail the gate")
			}
		})
	}
}

func TestExactComparisonNotRounded(t *testing.T) {
	// 7996 of 10000 lines = 79.96%: displays as 79.9 (rounded down) and fails an 80 threshold.
	lines := make(map[int]int, 10000)
	for i := 1; i <= 10000; i++ {
		if i <= 7996 {
			lines[i] = 1
		} else {
			lines[i] = 0
		}
	}
	cov := model.Coverage{"x.go": fc("x.go", lines)}
	r := Evaluate([]config.Condition{{Metric: "line_coverage", Op: "lt", Threshold: 80}}, Input{Coverage: cov})
	c := r.Conditions[0]
	if c.Status != StatusFailed || c.Value != 79.9 || r.Status != Failed {
		t.Fatalf("%+v", c)
	}
	if !strings.Contains(c.Detail, "79.9%") {
		t.Error(c.Detail)
	}
	// Exactly 80% passes.
	for i := 7997; i <= 8000; i++ {
		lines[i] = 1
	}
	r = Evaluate([]config.Condition{{Metric: "line_coverage", Op: "lt", Threshold: 80}}, Input{Coverage: cov})
	if r.Conditions[0].Status != StatusOK || r.Conditions[0].Value != 80 {
		t.Fatalf("%+v", r.Conditions[0])
	}
}

func TestBadConditionFails(t *testing.T) {
	conds := []config.Condition{
		{Metric: "bogus", Op: "gt"},
		{Metric: "findings", Op: "lt"},
		{Metric: "line_coverage", Op: "gt"},
	}
	r := Evaluate(conds, Input{})
	if r.Status != Failed {
		t.Fatal("must fail")
	}
	for _, c := range r.Conditions {
		if c.Status != StatusFailed || c.Detail == "" {
			t.Errorf("%+v", c)
		}
	}
}

func TestOrderAndSummary(t *testing.T) {
	cov := model.Coverage{"a.go": fc("a.go", map[int]int{1: 1, 2: 0})}
	conds := []config.Condition{
		{Metric: "new_line_coverage", Op: "lt", Threshold: 80},
		{Metric: "new_findings", MinSeverity: "major", Op: "gt", Threshold: 0},
		{Metric: "findings", MinSeverity: "info", Op: "gt", Threshold: 10},
		{Metric: "line_coverage", Op: "lt", Threshold: 90},
	}
	r := Evaluate(conds, Input{Coverage: cov, Findings: []model.Finding{fnd("critical", true)}})
	for i := range conds {
		if r.Conditions[i].Condition != conds[i] {
			t.Fatalf("order changed at %d", i)
		}
	}
	got := Summary(r)
	want := "Quality gate: FAILED\n" +
		"  [NO DATA] new line coverage: no data\n" +
		"  [FAIL] 1 new finding at major or above (threshold 0)\n" +
		"  [PASS] 1 finding at info or above (threshold 10)\n" +
		"  [FAIL] line coverage 50% (1 of 2 lines, threshold 90%)\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if Summary(r) != got {
		t.Error("not deterministic")
	}
	if s := Summary(Evaluate(nil, Input{})); s != "Quality gate: PASSED\n  (no conditions)\n" {
		t.Errorf("%q", s)
	}
}

func TestOnNoData(t *testing.T) {
	mk := func(on string) []config.Condition {
		return []config.Condition{{Metric: config.MetricLineCoverage, Op: "lt", Threshold: 50, OnNoData: on}}
	}
	for _, on := range []string{"", "pass"} {
		r := Evaluate(mk(on), Input{})
		if r.Status != Passed || r.Conditions[0].Status != StatusNoData {
			t.Fatalf("on=%q: %+v", on, r)
		}
	}
	r := Evaluate(mk("fail"), Input{})
	if r.Status != Failed || r.Conditions[0].Status != StatusFailed || !strings.Contains(r.Conditions[0].Detail, "no coverage data") {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(Summary(r), "no coverage data") {
		t.Fatal(Summary(r))
	}
	cov := model.Coverage{"a.go": fc("a.go", map[int]int{1: 1})}
	r = Evaluate(mk("fail"), Input{Coverage: cov})
	if r.Status != Passed || r.Conditions[0].Status != StatusOK {
		t.Fatalf("data present must be unchanged: %+v", r)
	}
}
