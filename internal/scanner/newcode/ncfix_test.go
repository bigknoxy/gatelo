package newcode

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A commit that only deletes lines is name-status M with no added line. Its
// path must still be in the result, with an empty set, so that a path-only
// finding counts as new while a finding on a retained line does not.
func TestComputeDeletionOnlyKeepsPath(t *testing.T) {
	t.Parallel()
	needGit(t)
	d := newRepo(t)
	write(t, d, "bundle", "removed\nretained\n")
	b := commit(t, d, "base")
	write(t, d, "bundle", "retained\n")
	commit(t, d, "delete line")

	for _, opt := range []Options{
		{Dir: d, Base: b},
		{Dir: d, Base: b, Head: "HEAD"},
	} {
		r := compute(t, opt)
		set, ok := r.Lines["bundle"]
		if !ok {
			t.Fatalf("head=%q: bundle missing from result: %v", opt.Head, r.Lines)
		}
		if len(set) != 0 {
			t.Errorf("head=%q: bundle has lines %v, want none", opt.Head, set)
		}
		if !r.Lines.Intersects("bundle", 0, 0) {
			t.Errorf("head=%q: path-only finding on deletion-only file is not new", opt.Head)
		}
		if r.Lines.Intersects("bundle", 1, 1) {
			t.Errorf("head=%q: finding on retained line 1 is new", opt.Head)
		}
	}
}

// fakeGitNoNameStatus behaves like git except that `diff --name-status`
// prints nothing, so the patch and the status disagree.
func fakeGitNoNameStatus(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell wrapper")
	}
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not on PATH")
	}
	script := filepath.Join(t.TempDir(), "git-wrapper")
	body := "#!/bin/sh\ncase \"$*\" in\n*--name-status*) exit 0 ;;\nesac\nexec '" + real + "' \"$@\"\n"
	if err := writeExecutable(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

// A patch that reports added lines for a path name-status does not list as
// changed is an error, not a silently partial result.
func TestComputePatchStatusMismatchIsError(t *testing.T) {
	needGit(t)
	d := newRepo(t)
	write(t, d, "a", "one\n")
	b := commit(t, d, "base")
	write(t, d, "a", "one\ntwo\n")
	commit(t, d, "add line")

	_, err := Compute(context.Background(), Options{Dir: d, Base: b, GitPath: fakeGitNoNameStatus(t)})
	if err == nil || !strings.Contains(err.Error(), "name-status") {
		t.Fatalf("want patch/name-status mismatch error, got %v", err)
	}
}
