package newcode

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

// filteredClone builds base and head commits of secret.env with no filter
// configured, then clones with a repo-local filter "x" and makes the file
// stat-dirty so that a Git worktree diff would run the clean filter on it.
func filteredClone(t *testing.T, baseContent, headContent, clean, smudge string) (dir, base string) {
	t.Helper()
	needGit(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell script filter")
	}
	script := func(body string) string {
		p := filepath.Join(t.TempDir(), "filter.sh")
		if err := writeExecutable(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return "'" + p + "'"
	}
	origin := newRepo(t)
	write(t, origin, ".gitattributes", "*.env filter=x\n")
	write(t, origin, "secret.env", baseContent)
	base = commit(t, origin, "base")
	write(t, origin, "secret.env", headContent)
	write(t, origin, "other.txt", "other\n")
	commit(t, origin, "head")
	dir = filepath.Join(t.TempDir(), "ci")
	out, err := exec.Command("git", "clone", "-q", "-c", "filter.x.clean="+script(clean),
		"-c", "filter.x.smudge="+script(smudge), origin, dir).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "secret.env"), later, later); err != nil {
		t.Fatal(err)
	}
	return dir, base
}

func cleanFilterClone(t *testing.T) (string, string) {
	return filteredClone(t, "one\ntwo\nthree\n", "one\ntwo\nthree\nTOKEN=placeholder\n",
		"cat >/dev/null\nprintf 'version placeholder\\noid placeholder\\nsize 10\\n'", "cat")
}

func wantWholeFileNew(t *testing.T, res *Result, path string) {
	t.Helper()
	if lines, ok := res.Lines[path]; !ok || lines != nil {
		t.Errorf("%s should be whole-file new: present=%v lines=%v", path, ok, linesOf(res.Lines, path))
	}
}

func TestComputeCleanFilterKeepsAddedLine(t *testing.T) {
	t.Parallel()
	dir, base := cleanFilterClone(t)
	res := compute(t, Options{Dir: dir, Base: base})
	if !res.Lines.Has("secret.env", 4) {
		t.Errorf("added line 4 is not new: %v", res.Lines)
	}
}

// TestComputeCleanFilterNotApplied: the worktree bytes equal the HEAD blob, so
// the file is not whole-file new, and the clean filter (which would rewrite the
// file to a pointer) never decides the result: the committed added line 4 is
// new and lines 1-3, unchanged since base, are not.
func TestComputeCleanFilterNotApplied(t *testing.T) {
	t.Parallel()
	dir, base := cleanFilterClone(t)
	res := compute(t, Options{Dir: dir, Base: base})
	if got := linesOf(res.Lines, "secret.env"); !reflect.DeepEqual(got, []int{4}) {
		t.Errorf("secret.env new lines = %v, want [4]", got)
	}
}

func TestComputeSmudgedFileWholeFileNew(t *testing.T) {
	t.Parallel()
	dir, base := filteredClone(t, "one\ntwo\n", "one\ntwo\n", "sed '/^TOKEN=/d'", "cat\necho TOKEN=placeholder")
	if got, err := os.ReadFile(filepath.Join(dir, "secret.env")); err != nil || string(got) != "one\ntwo\nTOKEN=placeholder\n" {
		t.Fatalf("precondition: checkout %q %v", got, err)
	}
	wantWholeFileNew(t, compute(t, Options{Dir: dir, Base: base}), "secret.env")
}
