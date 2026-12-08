package runner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

type coverageAdapter struct {
	fake
	report func(Validation) (Coverage, error)
}

func (a coverageAdapter) Coverage(v Validation) (Coverage, error) { return a.report(v) }

func reports(c Coverage) coverageAdapter {
	return coverageAdapter{report: func(Validation) (Coverage, error) { return c, nil }}
}

// coverageRoot is a tree holding f.txt (where oneSARIF has its finding), the
// given files and d/g.txt.
func coverageRoot(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range append(files, "f.txt", "d/g.txt") {
		if err := os.WriteFile(filepath.Join(root, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runCoverage(t *testing.T, a Adapter, root string) Result {
	t.Helper()
	return r2Run(t, a, root, oneSARIF, Options{})
}

func assertCoverageFailed(t *testing.T, r Result, want string) {
	t.Helper()
	if r.Status != StatusFailed || r.Findings != nil || r.Partial || !reflect.DeepEqual(r.Coverage, Coverage{}) ||
		!strings.HasPrefix(r.Reason, "coverage: ") || !strings.Contains(r.Reason, want) {
		t.Fatalf("want failure containing %q: %+v", want, r)
	}
}

func TestCoverageFindingOutsideAnalysedFailsWhenKnown(t *testing.T) {
	for name, c := range map[string]Coverage{
		"empty":   {Known: true},
		"other":   {Known: true, Analysed: []string{"d/g.txt"}},
		"skipped": {Known: true, Skipped: []SkippedFile{{"f.txt", "extension"}}},
	} {
		t.Run(name, func(t *testing.T) {
			assertCoverageFailed(t, runCoverage(t, reports(c), coverageRoot(t)), "finding outside the analysed set: f.txt")
		})
	}
}

func TestCoverageFindingOutsideAnalysedIgnoredWhenNotKnown(t *testing.T) {
	r := runCoverage(t, reports(Coverage{Analysed: []string{"d/g.txt"}}), coverageRoot(t))
	if r.Status != StatusOK || len(r.Findings) != 1 || r.Coverage.Known || r.Partial || len(r.Warnings) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestCoverageIsSortedAndUnique(t *testing.T) {
	analysed := []string{"f.txt", "d/g.txt", "f.txt"}
	r := runCoverage(t, reports(Coverage{Known: true, Analysed: analysed, Skipped: []SkippedFile{{"b", "x"}, {"a", "y"}, {"b", "x"}}}), coverageRoot(t, "a", "b"))
	want := Coverage{Known: true, Analysed: []string{"d/g.txt", "f.txt"}, Skipped: []SkippedFile{{"a", "y"}, {"b", "x"}}}
	if r.Status != StatusOK || len(r.Findings) != 1 || !r.Partial || !reflect.DeepEqual(r.Coverage, want) {
		t.Fatalf("%+v", r)
	}
	if analysed[0] != "f.txt" {
		t.Error("the adapter's slice was reordered")
	}
	if w := []string{"fake: skipped 2 file(s) (x: 1, y: 1): a, b"}; !reflect.DeepEqual(r.Warnings, w) {
		t.Errorf("warnings %q", r.Warnings)
	}
}

func TestCoverageOverlapFails(t *testing.T) {
	for _, known := range []bool{true, false} {
		c := Coverage{Known: known, Analysed: []string{"d/g.txt", "f.txt"}, Skipped: []SkippedFile{{"d/g.txt", "extension"}}}
		assertCoverageFailed(t, runCoverage(t, reports(c), coverageRoot(t)), "both analysed and skipped: d/g.txt")
	}
}

func TestCoverageTwoSkipReasonsFail(t *testing.T) {
	c := Coverage{Skipped: []SkippedFile{{"d/g.txt", "a"}, {"d/g.txt", "b"}}}
	assertCoverageFailed(t, runCoverage(t, reports(c), coverageRoot(t)), "two reasons")
}

func TestCoverageSkippedWarningLimit(t *testing.T) {
	for _, n := range []int{0, 20, 21, 25} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var files []string
			var skipped []SkippedFile
			for i := range n {
				name := fmt.Sprintf("s%02d", i)
				files = append(files, name)
				skipped = append(skipped, SkippedFile{name, "extension"})
			}
			r := runCoverage(t, reports(Coverage{Skipped: skipped}), coverageRoot(t, files...))
			if r.Status != StatusOK || r.Partial != (n > 0) || len(r.Coverage.Skipped) != n {
				t.Fatalf("%+v", r)
			}
			if n == 0 {
				if len(r.Warnings) != 0 {
					t.Fatalf("%q", r.Warnings)
				}
				return
			}
			want := fmt.Sprintf("fake: skipped %d file(s) (extension: %d): %s", n, n, strings.Join(files[:min(n, 20)], ", "))
			if n > 20 {
				want += fmt.Sprintf(" and %d more", n-20)
			}
			if len(r.Warnings) != 1 || r.Warnings[0] != want {
				t.Fatalf("got  %q\nwant %q", r.Warnings, want)
			}
		})
	}
}

func TestCoverageSkippedPathIsSanitized(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("control characters in file names")
	}
	name := "a\x1bb\u202ec\nd"
	r := runCoverage(t, reports(Coverage{Skipped: []SkippedFile{{name, "e\x1bx\u202e"}}}), coverageRoot(t, name))
	if r.Status != StatusOK || len(r.Warnings) != 1 {
		t.Fatalf("%+v", r)
	}
	if want := "fake: skipped 1 file(s) (e?x: 1): a?bcd"; r.Warnings[0] != want {
		t.Errorf("got %q want %q", r.Warnings[0], want)
	}
	if r.Coverage.Skipped[0].Path != name {
		t.Errorf("Coverage must keep the real name: %q", r.Coverage.Skipped[0].Path)
	}
}

func TestCoverageSkippedWarningBoundsLength(t *testing.T) {
	long := strings.Repeat("é", 5000)
	w := skippedWarning("fake", []SkippedFile{{long, long}})
	if n := utf8.RuneCountInString(w); n > 450 || !utf8.ValidString(w) {
		t.Errorf("%d runes", n)
	}
}

func TestCoverageSkippedWarningBoundsReasons(t *testing.T) {
	long := strings.Repeat("r", 150)
	skipped := make([]SkippedFile, 10000)
	for i := range skipped {
		skipped[i] = SkippedFile{Path: fmt.Sprintf("f%05d", i), Reason: fmt.Sprintf("%s%05d", long, i)}
	}
	w := skippedWarning("fake", skipped)
	if len(w) > 4096 {
		t.Fatalf("warning has %d bytes for 10000 distinct reasons", len(w))
	}
	if !strings.Contains(w, "other reason(s)") {
		t.Errorf("no count of hidden reasons: %q", w)
	}
}

func TestCoverageReporterErrorFails(t *testing.T) {
	a := coverageAdapter{report: func(Validation) (Coverage, error) {
		return Coverage{Known: true, Analysed: []string{"f.txt"}}, errors.New("no inventory\u202e\x1b")
	}}
	r := runCoverage(t, a, coverageRoot(t))
	assertCoverageFailed(t, r, "no inventory?")
	if strings.ContainsRune(r.Reason, '‮') {
		t.Errorf("%q", r.Reason)
	}
}

func TestCoverageRejectsBadPaths(t *testing.T) {
	root := coverageRoot(t)
	outside := filepath.Join(filepath.Dir(root), "outside.txt")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := []string{"", ".", "..", "../outside.txt", "d/../f.txt", "./f.txt", "d//g.txt", "d/", "d", "missing", outside, filepath.ToSlash(filepath.Join(root, "f.txt")), "F.TXT"}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("f.txt", filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("d", filepath.Join(root, "dl")); err != nil {
			t.Fatal(err)
		}
		bad = append(bad, "link", "dl/g.txt", "x\u202e/../..")
	}
	for _, p := range bad {
		for set, c := range map[string]Coverage{
			"analysed": {Analysed: []string{p}},
			"skipped":  {Skipped: []SkippedFile{{p, "extension"}}},
		} {
			r := runCoverage(t, reports(c), root)
			assertCoverageFailed(t, r, set+" set: finding path")
			if strings.ContainsRune(r.Reason, '‮') {
				t.Errorf("%q", r.Reason)
			}
		}
	}
}

type coverageMutator struct {
	coverageAdapter
	order *[]string
}

func (a coverageMutator) Validate(v Validation) ([]string, error) {
	*a.order = append(*a.order, "validate")
	v.Findings[0].Location.Path = "changed"
	return nil, nil
}

// Coverage runs after Validate, on its own copy, and cannot change findings.
func TestCoverageCannotChangeFindings(t *testing.T) {
	var order []string
	a := coverageMutator{order: &order}
	a.report = func(v Validation) (Coverage, error) {
		order = append(order, "coverage")
		if v.Findings[0].Location.Path != "f.txt" || v.Dir == "" || v.Root == "" {
			t.Errorf("%+v", v)
		}
		v.Findings[0].Location.Path = "d/g.txt"
		return Coverage{Known: true, Analysed: []string{"f.txt"}}, nil
	}
	r := runCoverage(t, a, coverageRoot(t))
	if r.Status != StatusOK || len(r.Findings) != 1 || r.Findings[0].Location.Path != "f.txt" || strings.Join(order, ",") != "validate,coverage" {
		t.Fatalf("%v %+v", order, r)
	}
}

func TestNoCoverageReporterIsNotKnown(t *testing.T) {
	r := runCoverage(t, fake{}, coverageRoot(t))
	if r.Status != StatusOK || r.Partial || !reflect.DeepEqual(r.Coverage, Coverage{}) {
		t.Fatalf("%+v", r)
	}
}
