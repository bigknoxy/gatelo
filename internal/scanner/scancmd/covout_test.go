package scancmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gatelo/internal/scanner/gate"
	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/sarif"
)

func summaryOf(engines ...runner.Result) string {
	var b bytes.Buffer
	printSummary(&b, nil, nil, nil, gate.Result{}, engines)
	return b.String()
}

func coverageLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "Coverage ") {
			out = append(out, l)
		}
	}
	return out
}

func TestSummaryCoverageLines(t *testing.T) {
	skip := []runner.SkippedFile{{Path: "secret-path.x", Reason: "extension"}}
	out := summaryOf(
		runner.Result{Engine: "zeta", Status: runner.StatusOK, Coverage: runner.Coverage{Known: true, Analysed: []string{"a", "b"}, Skipped: skip}},
		runner.Result{Engine: "none", Status: runner.StatusOK},
		runner.Result{Engine: "listed", Status: runner.StatusOK, Coverage: runner.Coverage{Analysed: []string{"a"}}},
		runner.Result{Engine: "absent", Status: runner.StatusNotApplicable, Coverage: runner.Coverage{Known: true}},
		runner.Result{Engine: "alpha", Status: runner.StatusOK, Coverage: runner.Coverage{Analysed: []string{"a"}, Skipped: skip}},
		runner.Result{Engine: "empty", Status: runner.StatusOK, Coverage: runner.Coverage{Known: true}},
	)
	want := []string{
		"Coverage zeta: 2 analysed, 1 skipped",
		"Coverage alpha: ? analysed, 1 skipped (analysed set unknown)",
		"Coverage empty: 0 analysed, 0 skipped",
	}
	if got := coverageLines(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("coverage lines = %q, want %q", got, want)
	}
	if strings.Contains(out, "secret-path") || !strings.Contains(out, "Not-applicable engines: absent\n") {
		t.Fatal(out)
	}
}

func TestSummaryNoCoverageLine(t *testing.T) {
	out := summaryOf(
		runner.Result{Engine: "none", Status: runner.StatusOK},
		runner.Result{Engine: "absent", Status: runner.StatusNotApplicable, Coverage: runner.Coverage{Skipped: []runner.SkippedFile{{Path: "a", Reason: "r"}}}},
	)
	if got := coverageLines(out); got != nil {
		t.Fatalf("coverage lines = %q", got)
	}
}

// scanCoverage runs a scan with one engine and returns stdout and the run
// properties of the --out file.
func scanCoverage(t *testing.T, a runner.Adapter) (string, map[string]json.RawMessage) {
	t.Helper()
	root, _ := testRepo(t)
	fakeEngine(t, emit(leakSARIF))
	stubAdapters(t, []runner.Adapter{a})
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks", "--out", "o.sarif")
	if code != 1 {
		t.Fatal(code, out, errs)
	}
	b, err := os.ReadFile(filepath.Join(root, "o.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Properties map[string]json.RawMessage `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Runs) != 1 {
		t.Fatal(err, string(b))
	}
	return out, doc.Runs[0].Properties
}

func TestScanReportsCoverage(t *testing.T) {
	// Nine distinct reasons: one more than the warning names. The first holds
	// an escape and a right-to-left override.
	skipped := []runner.SkippedFile{{Path: "src.go", Reason: "a\x1bb\u202ec"}}
	for _, n := range []string{"b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		skipped = append(skipped, runner.SkippedFile{Path: n, Reason: "r-" + n})
	}
	root, _ := testRepo(t)
	for _, s := range skipped[1:] {
		write(t, root, s.Path, "x\n")
	}
	write(t, root, "src.go", "one\ntwo\n")
	fakeEngine(t, emit(leakSARIF))
	// The finding is in src.go, which is skipped; the set is not Known.
	stubAdapters(t, []runner.Adapter{skippingAdapter{skipped: skipped}})
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks", "--out", "o.sarif")
	if code != 1 {
		t.Fatal(code, out, errs)
	}
	if want := "Coverage gitleaks: ? analysed, 10 skipped (analysed set unknown)\n"; !strings.Contains(out, want) {
		t.Errorf("stdout lacks %q: %s", want, out)
	}
	b, err := os.ReadFile(filepath.Join(root, "o.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Properties struct {
				Coverage map[string]sarif.Coverage `json:"gatelo/coverage"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Runs) != 1 {
		t.Fatal(err, string(b))
	}
	want := map[string]sarif.Coverage{"gitleaks": {Skipped: 10, SkippedByReason: map[string]int{
		"a?bc": 1, "r-b": 1, "r-c": 1, "r-d": 1, "r-e": 1, "r-f": 1, "r-g": 1, "r-h": 1, "other": 2,
	}}}
	if got := doc.Runs[0].Properties.Coverage; !reflect.DeepEqual(got, want) {
		t.Errorf("coverage = %+v, want %+v", got, want)
	}
}

func TestScanWithoutCoverageHasNoRunProperties(t *testing.T) {
	out, props := scanCoverage(t, skippingAdapter{})
	delete(props, "gatelo/engines") // completeness is recorded independently of coverage
	if len(props) != 0 || coverageLines(out) != nil {
		t.Fatal(props, out)
	}
}

func TestSkippedByReasonCap(t *testing.T) {
	var skipped []runner.SkippedFile
	for _, r := range []string{"a", "b", "c", "d", "e", "f", "g", "other", "y", "y", "z"} {
		skipped = append(skipped, runner.SkippedFile{Reason: r})
	}
	want := map[string]int{"a": 1, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1, "g": 1, "other": 4}
	if got := runner.SkippedByReason(skipped); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

func TestSkippedByReasonCleans(t *testing.T) {
	got := runner.SkippedByReason([]runner.SkippedFile{{Reason: "x\x1b[31m\u202ey"}, {Reason: "x\x1b[31my"}})
	if want := map[string]int{"x?[31my": 2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}
