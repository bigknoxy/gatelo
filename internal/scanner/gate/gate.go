// Package gate evaluates the quality gate locally.
package gate

import (
	"fmt"
	"strconv"
	"strings"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/model"
)

// Condition status values.
const (
	StatusOK     = "ok"
	StatusFailed = "failed"
	StatusNoData = "no_data"
)

// Gate status values.
const (
	Passed = "passed"
	Failed = "failed"
)

// Input is what the gate evaluates.
type Input struct {
	Findings []model.Finding // IsNewCode already set; suppressed findings are not counted
	Coverage model.Coverage  // nil when no coverage report was imported
	NewLines model.LineSet   // nil when the new-code set is unknown
}

// ConditionResult is the outcome of one condition.
type ConditionResult struct {
	Condition config.Condition
	Status    string  // "ok", "failed", "no_data"
	Value     float64 // count, or percent rounded DOWN to one decimal for coverage
	Detail    string
}

// Result is the outcome of the gate.
type Result struct {
	Status     string // "passed" or "failed"; no_data conditions do not fail the gate unless on_no_data is "fail", which reports them as failed
	Conditions []ConditionResult
}

// Evaluate evaluates conds against in. Result.Conditions has the order of conds.
// A condition with an unknown metric or op (which config validation rejects)
// is reported as failed so a bad condition can never silently pass.
func Evaluate(conds []config.Condition, in Input) Result {
	res := Result{Status: Passed, Conditions: make([]ConditionResult, 0, len(conds))}
	for _, c := range conds {
		var cr ConditionResult
		switch c.Metric {
		case config.MetricFindings:
			cr = evalFindings(c, in, false)
		case config.MetricNewFindings:
			cr = evalFindings(c, in, true)
		case config.MetricLineCoverage:
			cr = evalCoverage(c, in, false)
		case config.MetricNewLineCoverage:
			cr = evalCoverage(c, in, true)
		default:
			cr = ConditionResult{Condition: c, Status: StatusFailed, Detail: fmt.Sprintf("unsupported metric %q", c.Metric)}
		}
		if cr.Status == StatusFailed {
			res.Status = Failed
		}
		res.Conditions = append(res.Conditions, cr)
	}
	return res
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func bad(c config.Condition) ConditionResult {
	return ConditionResult{Condition: c, Status: StatusFailed, Detail: fmt.Sprintf("unsupported op %q for metric %s", c.Op, c.Metric)}
}

func evalFindings(c config.Condition, in Input, newOnly bool) ConditionResult {
	if c.Op != "gt" {
		return bad(c)
	}
	sev := model.Severity(c.MinSeverity)
	min := sev.Rank()
	if min == 0 { // empty or unknown threshold severity: everything counts
		sev, min = model.SeverityInfo, 1
	}
	n := 0
	for i := range in.Findings {
		f := &in.Findings[i]
		if f.Suppressed != nil || (newOnly && !f.IsNewCode) {
			continue
		}
		// A finding with an unknown or empty severity counts as major.
		r := f.Severity.Rank()
		if r == 0 {
			r = model.SeverityMajor.Rank()
		}
		if r >= min {
			n++
		}
	}
	noun := "findings"
	if newOnly {
		noun = "new findings"
	}
	if n == 1 {
		noun = strings.TrimSuffix(noun, "s")
	}
	cr := ConditionResult{Condition: c, Status: StatusOK, Value: float64(n),
		Detail: fmt.Sprintf("%d %s at %s or above (threshold %s)", n, noun, sev, num(c.Threshold))}
	if float64(n) > c.Threshold {
		cr.Status = StatusFailed
	}
	return cr
}

func evalCoverage(c config.Condition, in Input, newOnly bool) ConditionResult {
	label := "line coverage"
	if newOnly {
		label = "new line coverage"
	}
	noData := ConditionResult{Condition: c, Status: StatusNoData, Detail: label + ": no data"}
	if c.OnNoData == "fail" {
		noData.Status = StatusFailed
		noData.Detail = label + ": no coverage data (on_no_data: fail)"
	}
	if c.Op != "lt" {
		return bad(c)
	}
	if in.Coverage == nil || (newOnly && in.NewLines == nil) {
		return noData
	}
	covered, total := 0, 0
	for path, fc := range in.Coverage {
		if fc == nil {
			continue
		}
		for line, hits := range fc.Lines {
			if newOnly && !in.NewLines.Has(path, line) {
				continue
			}
			total++
			if hits > 0 {
				covered++
			}
		}
	}
	if total == 0 {
		return noData
	}
	// Round down to one decimal with integer math so the display is never
	// better than reality; compare with the exact ratio.
	val := float64(covered*1000/total) / 10
	cr := ConditionResult{Condition: c, Status: StatusOK, Value: val,
		Detail: fmt.Sprintf("%s %s%% (%d of %d lines, threshold %s%%)", label, num(val), covered, total, num(c.Threshold))}
	if float64(covered)*100 < c.Threshold*float64(total) {
		cr.Status = StatusFailed
	}
	return cr
}

// Summary renders r as short plain text, one line per condition.
func Summary(r Result) string {
	var b strings.Builder
	if r.Status == Passed {
		b.WriteString("Quality gate: PASSED\n")
	} else {
		b.WriteString("Quality gate: FAILED\n")
	}
	if len(r.Conditions) == 0 {
		b.WriteString("  (no conditions)\n")
	}
	for _, c := range r.Conditions {
		mark := "PASS"
		switch c.Status {
		case StatusFailed:
			mark = "FAIL"
		case StatusNoData:
			mark = "NO DATA"
		}
		fmt.Fprintf(&b, "  [%s] %s\n", mark, c.Detail)
	}
	return b.String()
}
