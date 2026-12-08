package runner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dirTree writes a file at every path, given with "/" separators, under a new
// directory and returns that directory.
func dirTree(t *testing.T, paths ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, p := range paths {
		r2Write(t, filepath.Join(root, filepath.FromSlash(p)))
	}
	return root
}

func dirChecker(t *testing.T, root string) *pathChecker {
	t.Helper()
	c, err := newPathChecker(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	return c
}

// nestedPaths returns sorted paths in more directories, at several depths, than
// the tests below allow to be open.
func nestedPaths() []string {
	var paths []string
	for i := range 12 {
		top := fmt.Sprintf("d%02d", i)
		paths = append(paths, top+"/f", top+"/s/t/f", top+"/u/f", top+"/z")
	}
	slices.Sort(paths)
	return paths
}

// openCounter counts the handles a checker has really left open: every handle
// it has ever cached that still works.
type openCounter map[*os.Root]bool

func (o openCounter) count(c *pathChecker) int {
	for _, d := range c.dirs {
		o[d.handle] = true
	}
	n := 0
	for h := range o {
		if _, err := h.Stat("."); err == nil {
			n++
		}
	}
	return n
}

func TestDirsCoverageBeyondOpenLimit(t *testing.T) {
	const limit, depth = 5, 3
	lower(t, &maxOpenDirs, limit)
	paths := nestedPaths()
	root := dirTree(t, paths...)

	cov := Coverage{Known: true, Analysed: paths[:len(paths)/2]}
	for _, p := range paths[len(paths)/2:] {
		cov.Skipped = append(cov.Skipped, SkippedFile{Path: p, Reason: "extension"})
	}
	got, err := checkCoverage(root, cov, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Analysed)+len(got.Skipped) != len(paths) {
		t.Fatalf("%+v", got)
	}

	c := dirChecker(t, root)
	handles := openCounter{}
	peak := 0
	// The handle being opened is not cached yet.
	c.beforeOpen = func(string) { peak = max(peak, handles.count(c)+1) }
	for _, p := range paths {
		if err := c.check(p); err != nil {
			t.Fatal(err)
		}
		peak = max(peak, handles.count(c))
	}
	if peak > limit+depth {
		t.Fatalf("%d handles open, limit %d and depth %d", peak, limit, depth)
	}
	if len(handles) <= limit+depth {
		t.Fatalf("only %d directories opened, the limit was not exercised", len(handles))
	}
}

// A path deeper than the limit keeps its ancestors open and nothing else.
func TestDirsPathDeeperThanOpenLimit(t *testing.T) {
	lower(t, &maxOpenDirs, 2)
	paths := []string{"a/b/c/d/e/f", "g/h/i/j/k/f", "a/b/c/d/e/f", "a/b/f"}
	c := dirChecker(t, dirTree(t, paths...))
	handles := openCounter{}
	for _, p := range paths {
		if err := c.check(p); err != nil {
			t.Fatal(err)
		}
		if n := handles.count(c); n > 6 { // the root and five ancestors
			t.Fatalf("%s: %d handles open", p, n)
		}
	}
}

func TestDirsUnsortedFindingPathsRevisitEvicted(t *testing.T) {
	lower(t, &maxOpenDirs, 3)
	paths := nestedPaths()
	root := dirTree(t, paths...)
	var order []string
	for i := range paths {
		order = append(order, paths[i*7%len(paths)]) // 7 is coprime to 48
	}
	c := dirChecker(t, root)
	opens := map[string]int{}
	c.beforeOpen = func(dir string) { opens[dir]++ }
	for _, p := range order {
		if err := c.check(p); err != nil {
			t.Fatal(err)
		}
	}
	if opens["d00"] < 2 {
		t.Fatalf("d00 opened %d time(s), nothing was revisited", opens["d00"])
	}
	// The parser sorts findings by primary path, so only secondary locations
	// keep this order through a run.
	r := r2Run(t, fake{}, root, r2Doc("", r2Result(paths[0], order...)), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 || len(r.Findings[0].SecondaryLocations) != len(order) {
		t.Fatalf("%s %s %q", r.Status, r.Reason, r.Warnings)
	}
}

// An evicted directory gets the checks of a first open: a symlink put in its
// place is refused, whether it appears before the reopening or during it.
func TestDirsSymlinkAfterEvictionFails(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(fmt.Sprintf("during=%t", during), func(t *testing.T) {
			lower(t, &maxOpenDirs, 2)
			root := dirTree(t, "a/f", "b/f")
			c := dirChecker(t, root)
			for _, p := range []string{"a/f", "b/f"} {
				if err := c.check(p); err != nil {
					t.Fatal(err)
				}
			}
			if _, ok := c.dirs["a"]; ok {
				t.Fatal("a was not evicted")
			}
			swapped := false
			swap := func() {
				swapped = true
				if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "old")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
					t.Skipf("symlinks not available: %v", err)
				}
			}
			if during {
				c.beforeOpen = func(dir string) {
					if dir == "a" && !swapped {
						swap()
					}
				}
			} else {
				swap()
			}
			err := c.check("a/f")
			if !swapped {
				t.Fatal("the hook did not run on reopening")
			}
			want := "is not a directory"
			if during {
				want = errChanged.Error()
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err %v, want %q", err, want)
			}
			if _, ok := c.dirs["a"]; ok {
				t.Fatal("the refused directory was cached")
			}
		})
	}
}

func TestDirsRereadsChargeNameBudget(t *testing.T) {
	lower(t, &maxOpenDirs, 2)
	// One read of each directory is 2 root entries and 1 in each of a and b.
	lower(t, &maxCachedNames, 10)
	root := dirTree(t, "a/f", "b/f")

	c := dirChecker(t, root)
	var err error
	checked := 0
	for ; checked < 100 && err == nil; checked++ {
		err = c.check([]string{"a/f", "b/f"}[checked%2])
	}
	// 2 root entries and 8 reads of one entry fit; the 9th read does not.
	if !errors.Is(err, errTooManyNames) || checked != 9 {
		t.Fatalf("after %d checks: %v", checked, err)
	}

	// Primary paths reach the check sorted, so a run thrashes through the
	// secondary locations. The budget ends the run; it does not just drop them.
	doc := r2Doc("", r2Result("a/f", slices.Repeat([]string{"b/f", "a/f"}, 10)...))
	r := r2Run(t, fake{}, root, doc, Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "more than 10 directory entries") {
		t.Fatalf("%+v", r)
	}
}
