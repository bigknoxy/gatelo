package runner

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gatelo/internal/scanner/model"
)

// maxSkippedShown bounds the skipped paths that the warning names.
const maxSkippedShown = 20

// maxReasonsShown bounds the distinct skip reasons that the warning names.
const maxReasonsShown = 8

// SkippedFile is a file of the analysed tree that an engine did not analyse.
type SkippedFile struct {
	Path   string // repo-relative, with "/" separators
	Reason string // from a fixed per-adapter set, e.g. "extension", "build-constraint"
}

// Coverage is the set of files one engine run analysed and left out. Every
// path is a regular file of the tree, in the form finding paths take. Both
// lists are sorted by path, without duplicates, and have no path in common.
type Coverage struct {
	Known    bool // false: the engine cannot say what it analysed
	Analysed []string
	Skipped  []SkippedFile
}

// CoverageReporter is implemented by adapters that can say which files their
// engine analysed. The source of truth is the adapter's own inventory (written
// by Prepare into Validation.Dir), minus the files reported as not analysed.
//
// It runs after Validate and before suppression clearing and severity mapping,
// and is given its own copy of the same input. It cannot change findings. An
// error fails the run with StatusFailed, as does a path that is not a regular
// file of the tree under its exact name, a file listed both as analysed and as
// skipped, a file skipped for two different reasons and, when Known, a finding
// whose primary path is not in Analysed. The lists need not be sorted or free
// of repeated entries; the runner sorts them and removes repeats. Skipped
// files alone do not fail the run; they make it partial and add a warning.
type CoverageReporter interface {
	Coverage(v Validation) (Coverage, error)
}

// checkCoverage returns a sorted, duplicate-free copy of cov after checking it
// against the tree under root and against findings. Errors may repeat paths
// and must be cleaned before they are shown.
func checkCoverage(root string, cov Coverage, findings []model.Finding) (Coverage, error) {
	out := Coverage{Known: cov.Known, Analysed: slices.Clone(cov.Analysed), Skipped: slices.Clone(cov.Skipped)}
	slices.Sort(out.Analysed)
	out.Analysed = slices.Compact(out.Analysed)
	slices.SortFunc(out.Skipped, func(a, b SkippedFile) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Reason, b.Reason))
	})
	out.Skipped = slices.Compact(out.Skipped)

	c, err := newPathChecker(root)
	if err != nil {
		return Coverage{}, err
	}
	defer c.close()
	analysed := make(map[string]bool, len(out.Analysed))
	for _, p := range out.Analysed {
		if err := c.check(p); err != nil {
			return Coverage{}, fmt.Errorf("analysed set: %w", err)
		}
		analysed[p] = true
	}
	for i, s := range out.Skipped {
		if err := c.check(s.Path); err != nil {
			return Coverage{}, fmt.Errorf("skipped set: %w", err)
		}
		if analysed[s.Path] {
			return Coverage{}, errors.New("a file is both analysed and skipped: " + s.Path)
		}
		if i > 0 && out.Skipped[i-1].Path == s.Path {
			return Coverage{}, errors.New("a file is skipped for two reasons: " + s.Path)
		}
	}
	if out.Known {
		for _, f := range findings {
			if !analysed[f.Location.Path] {
				return Coverage{}, errors.New("finding outside the analysed set: " + f.Location.Path)
			}
		}
	}
	return out, nil
}

// countReasons counts the skipped files per cleaned reason. It returns the
// first maxReasonsShown reasons in sorted order, their counts, and the reasons
// beyond that bound with theirs.
func countReasons(skipped []SkippedFile) (shown, rest []string, counts map[string]int) {
	counts = map[string]int{}
	for _, s := range skipped {
		counts[reasonText(s.Reason)]++
	}
	reasons := make([]string, 0, len(counts))
	for r := range counts {
		reasons = append(reasons, r)
	}
	slices.Sort(reasons)
	n := min(len(reasons), maxReasonsShown)
	return reasons[:n], reasons[n:], counts
}

// SkippedByReason counts the skipped files per reason, cleaned and bounded as
// in the skip warning. Files with a reason beyond the bound are counted under
// "other".
func SkippedByReason(skipped []SkippedFile) map[string]int {
	shown, rest, counts := countReasons(skipped)
	out := make(map[string]int, len(shown)+1)
	for _, r := range shown {
		out[r] += counts[r]
	}
	for _, r := range rest {
		out["other"] += counts[r]
	}
	return out
}

// skippedWarning summarises the skipped files: the count per reason and the
// first maxSkippedShown paths. Paths and reasons come from the tree and from
// tool output, so both are cleaned and bounded.
func skippedWarning(engine string, skipped []SkippedFile) string {
	reasons, rest, counts := countReasons(skipped)
	otherReasons := len(rest)
	reasons = slices.Clone(reasons)
	for i, r := range reasons {
		reasons[i] = fmt.Sprintf("%s: %d", r, counts[r])
	}
	if otherReasons > 0 {
		reasons = append(reasons, fmt.Sprintf("%d other reason(s)", otherReasons))
	}
	shown := skipped[:min(len(skipped), maxSkippedShown)]
	paths := make([]string, len(shown))
	for i, s := range shown {
		paths[i] = reasonText(s.Path)
	}
	w := fmt.Sprintf("%s: skipped %d file(s) (%s): %s", engine, len(skipped), strings.Join(reasons, ", "), strings.Join(paths, ", "))
	if more := len(skipped) - len(shown); more > 0 {
		w += fmt.Sprintf(" and %d more", more)
	}
	return w
}
