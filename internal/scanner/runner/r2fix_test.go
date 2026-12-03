package runner

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func wantDropped(t *testing.T, r Result, n, kept int) {
	t.Helper()
	if r.Status != StatusOK || len(r.Findings) != 1 || len(r.Findings[0].SecondaryLocations) != kept {
		t.Fatalf("%+v", r)
	}
	want := fmt.Sprintf("dropped %d secondary location(s)", n)
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], want) {
		t.Fatalf("warnings %q, want %q", r.Warnings, want)
	}
}

func TestR2FixWarningCountsParserDrops(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("f.txt", "../escape", "%zz", "missing")), Options{})
	wantDropped(t, r, 3, 0)
}

func TestR2FixWarningCountsLimitCut(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	var secs []string
	for i := range 60 {
		name := fmt.Sprintf("s%02d", i)
		r2Write(t, filepath.Join(root, name))
		secs = append(secs, name)
	}
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("f.txt", secs...)), Options{})
	wantDropped(t, r, 10, 50)
}

func TestR2FixComponentLimit(t *testing.T) {
	root := t.TempDir()
	deepest := strings.Repeat("d/", maxPathComponents-1) + "f"
	r2Write(t, filepath.Join(root, filepath.FromSlash(deepest)))
	r := r2Run(t, fake{}, root, r2Doc("", r2Result(deepest)), Options{})
	if r.Status != StatusOK {
		t.Fatalf("at the limit: %+v", r)
	}
	over := "d/" + deepest
	r2Write(t, filepath.Join(root, filepath.FromSlash(over)))
	r = r2Run(t, fake{}, root, r2Doc("", r2Result(over)), Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "more than 256 components") {
		t.Fatalf("over the limit: %+v", r)
	}
	r = r2Run(t, fake{}, root, r2Doc("", r2Result(deepest, over)), Options{})
	wantDropped(t, r, 1, 0)
}

func lower(t *testing.T, limit *int, v int) {
	t.Helper()
	old := *limit
	*limit = v
	t.Cleanup(func() { *limit = old })
}

func TestR2FixDirEntryLimit(t *testing.T) {
	lower(t, &maxDirEntries, dirChunk+1) // needs a second chunk
	root := t.TempDir()
	for i := range dirChunk + 1 {
		r2Write(t, filepath.Join(root, "big", fmt.Sprintf("f%04d", i)))
	}
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("big/f0000")), Options{})
	if r.Status != StatusOK {
		t.Fatalf("at the limit: %+v", r)
	}
	r2Write(t, filepath.Join(root, "big", "extra"))
	r = r2Run(t, fake{}, root, r2Doc("", r2Result("big/f0000")), Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "more than 1025 entries") {
		t.Fatalf("over the limit: %+v", r)
	}
	r2Write(t, filepath.Join(root, "ok"))
	r = r2Run(t, fake{}, root, r2Doc("", r2Result("ok", "big/f0000", "big/f0001")), Options{})
	wantDropped(t, r, 2, 0)
}

func TestR2FixCachedDirLimit(t *testing.T) {
	lower(t, &maxCachedDirs, 2) // the root and one more
	root := t.TempDir()
	for _, p := range []string{"f", "a/f", "a/g", "b/f"} {
		r2Write(t, filepath.Join(root, filepath.FromSlash(p)))
	}
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("a/f", "a/g", "f")), Options{})
	if r.Status != StatusOK || len(r.Warnings) != 0 {
		t.Fatalf("at the limit: %+v", r)
	}
	for name, doc := range map[string]string{
		"primary":   r2Doc("", r2Result("a/f"), r2Result("b/f")),
		"secondary": r2Doc("", r2Result("a/f", "b/f")),
	} {
		r = r2Run(t, fake{}, root, doc, Options{})
		if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "too many directories (limit 2)") {
			t.Fatalf("%s: %+v", name, r)
		}
	}
}
