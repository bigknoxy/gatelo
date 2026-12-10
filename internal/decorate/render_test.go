package decorate

import (
	"bufio"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gatelo/internal/decorate/mdsafe"
	"gatelo/internal/scanner/gateresult"
	"gatelo/internal/scanner/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func at(f model.Finding, line int) model.Finding {
	f.Location.StartLine = line
	return f
}

func sampleReport(status string, findings ...model.Finding) *Report {
	r := newReport(findings)
	r.Gate = gateresult.Result{
		Schema:  gateresult.Schema,
		Status:  status,
		Version: "dev",
		Conditions: []gateresult.Condition{
			{Metric: "new_findings", MinSeverity: "major", Op: "gt", Value: float64(len(findings)), Status: "ok", Detail: "new findings at major or above (threshold 0)"},
			{Metric: "new_line_coverage", Op: "lt", Threshold: 80, Status: "no_data", Detail: "new line coverage: no data"},
		},
	}
	if status == "failed" {
		r.Gate.Conditions[0].Status = "failed"
	}
	return r
}

func mixedFindings() []model.Finding {
	return []model.Finding{
		at(finding("ruff", "F401", "pkg/a.py", model.SeverityMinor), 3),
		at(finding("gosec", "G401", "crypto/hash.go", model.SeverityMajor), 12),
		at(finding("gitleaks", "aws-access-token", "deploy/.env", model.SeverityBlocker), 1),
		at(finding("ruff", "E999", "pkg/b.py", model.SeverityCritical), 0),
	}
}

func TestSummaryGolden(t *testing.T) {
	long := make([]model.Finding, 40)
	for i := range long {
		long[i] = at(finding("ruff", "F401", "pkg/a.py", model.SeverityMinor), i+1)
	}
	for name, tc := range map[string]struct {
		report *Report
		opts   SummaryOptions
	}{
		"pass":           {sampleReport("passed", mixedFindings()[:1]...), SummaryOptions{Mode: ShowDetails}},
		"fail":           {sampleReport("failed", mixedFindings()...), SummaryOptions{Mode: ShowDetails, DroppedAnnotations: 2}},
		"fail-ado":       {sampleReport("failed", mixedFindings()...), SummaryOptions{Mode: ShowDetails, Dialect: mdsafe.ADO}},
		"no-findings":    {sampleReport("passed"), SummaryOptions{Mode: ShowDetails}},
		"security-count": {sampleReport("failed", mixedFindings()...), SummaryOptions{Mode: CountOnly}},
		"security-show":  {sampleReport("failed", mixedFindings()...), SummaryOptions{Mode: ShowDetails}},
		"truncated":      {sampleReport("failed", long...), SummaryOptions{Mode: ShowDetails, Limit: 1200}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Summary(tc.report, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", "golden", name+".md")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("summary differs from %s:\n%s", path, got)
			}
		})
	}
}

func TestSummaryWithholds(t *testing.T) {
	for _, tc := range []struct {
		mode          Mode
		hidden, shown []string
	}{
		{CountOnly, []string{"G401", "hash", "aws", ".env", "gosec", "gitleaks"}, []string{"F401", "E999", "details withheld; see the CI log or SARIF artifact"}},
		{Mode("typo"), []string{"G401", "aws"}, []string{"F401"}},
		{ShowDetails, []string{"aws", ".env", "gitleaks"}, []string{"G401", "hash.go", "details withheld"}},
	} {
		got, err := Summary(sampleReport("failed", mixedFindings()...), SummaryOptions{Mode: tc.mode})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range tc.hidden {
			if strings.Contains(got, s) {
				t.Errorf("mode %q shows %q:\n%s", tc.mode, s, got)
			}
		}
		for _, s := range tc.shown {
			if !strings.Contains(got, s) {
				t.Errorf("mode %q lacks %q:\n%s", tc.mode, s, got)
			}
		}
	}
}

func TestSummaryFailsClosed(t *testing.T) {
	r := sampleReport("passed")
	r.Gate.Status = "unknown"
	if got, err := Summary(r, SummaryOptions{}); err == nil || got != "" {
		t.Errorf("unknown status: got %q, %v", got, err)
	}
	if got, err := Summary(sampleReport("passed"), SummaryOptions{Limit: 200}); err == nil || got != "" {
		t.Errorf("no room for required content: got %q, %v", got, err)
	}
}

func TestSummaryStaysWithinLimit(t *testing.T) {
	many := make([]model.Finding, 3000)
	for i := range many {
		many[i] = at(finding("ruff", "F401", "pkg/\U0001F389.py", model.SeverityMinor), i+1)
	}
	for d, limit := range map[mdsafe.Dialect]int{mdsafe.GFM: 60000, mdsafe.ADO: 64000} {
		got, err := Summary(sampleReport("failed", many...), SummaryOptions{Dialect: d})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) > limit {
			t.Errorf("dialect %v: %d bytes, limit %d", d, len(got), limit)
		}
		if !strings.Contains(got, "more findings not shown") {
			t.Errorf("dialect %v: no truncation notice", d)
		}
	}
}

func hostileCorpus(t *testing.T) []string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "hostile.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		s, err := strconv.Unquote(sc.Text())
		if err != nil {
			t.Fatalf("%q: %v", sc.Text(), err)
		}
		out = append(out, s)
	}
	return out
}

// outsideCode drops backslash escapes and code spans, leaving the characters a
// renderer may give a meaning to.
func outsideCode(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		switch line[i] {
		case '\\':
			i += 2
		case '`':
			n := len(line[i:]) - len(strings.TrimLeft(line[i:], "`"))
			rest := line[i+n:]
			end := -1
			for j := 0; j < len(rest); {
				m := len(rest[j:]) - len(strings.TrimLeft(rest[j:], "`"))
				if m == n {
					end = j + m
					break
				}
				j += max(m, 1)
			}
			if end < 0 {
				b.WriteString("UNCLOSED`")
				i += n
				continue
			}
			i += n + end
		default:
			b.WriteByte(line[i])
			i++
		}
	}
	return b.String()
}

// pipes counts the unescaped "|", which is what splits a table row.
func pipes(line string) int { return strings.Count(line, "|") - strings.Count(line, `\|`) }

// assertInert checks that md has no HTML, link, mention, reference or broken
// table apart from what the renderer itself writes.
func assertInert(t *testing.T, md string) {
	t.Helper()
	columns := 0
	for _, line := range strings.Split(md, "\n") {
		if line == Marker {
			continue
		}
		bare := outsideCode(line)
		trimmed := strings.TrimLeft(bare, "#")
		if strings.ContainsAny(trimmed, "<>[]`#") || strings.Contains(line, "\u202e") {
			t.Errorf("live Markdown in line %q", line)
		}
		for _, s := range []string{"://", "www.", "mailto:", "@o", "GH-1", "deadbeefcafe"} {
			if strings.Contains(trimmed, s) {
				t.Errorf("autolink %q in line %q", s, line)
			}
		}
		if !strings.HasPrefix(line, "|") {
			columns = 0
		} else if columns == 0 {
			columns = pipes(line)
		} else if pipes(line) != columns {
			t.Errorf("table row has %d pipes, header %d: %q", pipes(line), columns, line)
		}
	}
}

func TestSummaryHostileCorpus(t *testing.T) {
	for _, s := range hostileCorpus(t) {
		f := finding(s, s, s, model.Severity(s))
		f.Message = s
		f.CanonicalRuleID = s
		logical := finding("ruff", "F401", "", model.SeverityMinor)
		logical.Location.Logical = s
		r := sampleReport("failed", f, logical)
		r.Gate.Version = s
		r.Gate.Conditions[0] = gateresult.Condition{Metric: s, MinSeverity: s, Op: s, Status: "failed", Detail: s}
		for _, d := range []mdsafe.Dialect{mdsafe.GFM, mdsafe.ADO} {
			for _, mode := range []Mode{ShowDetails, CountOnly} {
				got, err := Summary(r, SummaryOptions{Dialect: d, Mode: mode})
				if err != nil {
					t.Fatalf("%q: %v", s, err)
				}
				assertInert(t, got)
				if d == mdsafe.ADO && !strings.HasPrefix(got, Marker+"\n") {
					t.Errorf("%q: marker is not the first line", s)
				}
				if d == mdsafe.GFM && strings.Contains(got, "\n"+Marker) {
					t.Errorf("%q: forged marker line", s)
				}
			}
		}
	}
}
