package newcode

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
}

// TestMain keeps the host's git configuration away from the git commands that
// build fixtures. Setting it once leaves tests free to run in parallel.
func TestMain(m *testing.M) {
	for key, value := range map[string]string{
		"GIT_CONFIG_GLOBAL":   os.DevNull,
		"GIT_CONFIG_NOSYSTEM": "1",
		"GIT_TERMINAL_PROMPT": "0",
	} {
		if err := os.Setenv(key, value); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=T", "-c", "user.email=t@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.quotepath=on"}, args...)
	out, err := exec.Command("git", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	return dir
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeExecutable writes a script that a test then runs. No process is forked
// while the file is open for writing: a child of a parallel test would inherit
// the descriptor and running the script could fail with "text file busy".
func writeExecutable(path string, content []byte, mode os.FileMode) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, content, mode)
}

func numbered(n int, prefix string) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		b.WriteString(prefix + strconv.Itoa(i) + "\n")
	}
	return b.String()
}

func commit(t *testing.T, dir, msg string) string {
	t.Helper()
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", msg)
	return git(t, dir, "rev-parse", "HEAD")
}

func compute(t *testing.T, opt Options) *Result {
	t.Helper()
	res, err := Compute(context.Background(), opt)
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	return res
}

func scenarioRepo(t *testing.T) (dir, base, head string) {
	dir = newRepo(t)
	write(t, dir, "a.txt", numbered(5, "line"))
	write(t, dir, "del.txt", "x\ny\n")
	write(t, dir, "old.txt", numbered(10, "keep"))
	base = commit(t, dir, "base")

	write(t, dir, "a.txt", "line1\nCHANGED\nline3\nline4\nline5\nline6\n")
	git(t, dir, "rm", "-q", "del.txt")
	write(t, dir, "new.txt", "n1\nn2\n")
	git(t, dir, "mv", "old.txt", "renamed.txt")
	write(t, dir, "renamed.txt", strings.Replace(numbered(10, "keep"), "keep3\n", "EDITED\n", 1))
	write(t, dir, "späce dir/fü.txt", "u1\nu2\nu3\n")
	head = commit(t, dir, "head")
	return
}

func TestComputeScenario(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir, base, head := scenarioRepo(t)
	res := compute(t, Options{Dir: dir, Base: base, Head: head})
	if res.BaseSHA != base || res.HeadSHA != head {
		t.Errorf("shas: %s %s", res.BaseSHA, res.HeadSHA)
	}
	want := map[string][]int{
		"a.txt":            {2, 6},
		"new.txt":          {1, 2},
		"renamed.txt":      {3},
		"späce dir/fü.txt": {1, 2, 3},
	}
	if len(res.Lines) != len(want) {
		t.Errorf("keys: %v", res.Lines)
	}
	for p, w := range want {
		if got := linesOf(res.Lines, p); !reflect.DeepEqual(got, w) {
			t.Errorf("%s = %v want %v", p, got, w)
		}
	}
	if !reflect.DeepEqual(res.Deleted, []string{"del.txt"}) {
		t.Errorf("deleted = %v", res.Deleted)
	}
	if !reflect.DeepEqual(res.Renames, map[string]string{"old.txt": "renamed.txt"}) {
		t.Errorf("renames = %v", res.Renames)
	}
}

func TestComputeTreatsBinaryDiffsAsText(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "prod.env", "base\n")
	write(t, dir, "data", "base\n")
	base := commit(t, dir, "base")

	write(t, dir, ".gitattributes", "*.env -diff\n")
	write(t, dir, "prod.env", "base\nadded\n")
	write(t, dir, "data", "base\nadded\x00byte\n")
	head := commit(t, dir, "added lines")

	for _, optHead := range []string{head, ""} {
		res := compute(t, Options{Dir: dir, Base: base, Head: optHead})
		for _, name := range []string{"prod.env", "data"} {
			if !res.Lines.Has(name, 2) || res.Lines.Has(name, 1) {
				t.Errorf("head %q, %s: expected only line 2 to be new", optHead, name)
			}
		}
	}
}

func TestComputeDiverged(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "a.txt", numbered(5, "l"))
	fork := commit(t, dir, "c1")
	git(t, dir, "checkout", "-q", "-b", "feature")
	write(t, dir, "a.txt", strings.Replace(numbered(5, "l"), "l1\n", "F1\n", 1))
	write(t, dir, "f.txt", "f\n")
	commit(t, dir, "feature")
	git(t, dir, "checkout", "-q", "main")
	write(t, dir, "a.txt", strings.Replace(numbered(5, "l"), "l5\n", "M5\n", 1))
	write(t, dir, "m.txt", "m\n")
	mainTip := commit(t, dir, "main")

	res := compute(t, Options{Dir: dir, Base: "main", Head: "feature"})
	if res.BaseSHA != fork {
		t.Errorf("BaseSHA %s want fork %s", res.BaseSHA, fork)
	}
	if !reflect.DeepEqual(linesOf(res.Lines, "a.txt"), []int{1}) || !res.Lines.Has("f.txt", 1) {
		t.Errorf("lines: %v", res.Lines)
	}
	if _, ok := res.Lines["m.txt"]; ok || res.Lines.Has("a.txt", 5) {
		t.Errorf("base-only changes leaked: %v", res.Lines)
	}
	if len(res.Deleted) != 0 {
		t.Errorf("deleted: %v", res.Deleted)
	}

	res = compute(t, Options{Dir: dir, Base: "main", Head: "feature", NoMergeBase: true})
	if res.BaseSHA != mainTip {
		t.Errorf("NoMergeBase BaseSHA %s want %s", res.BaseSHA, mainTip)
	}
	if !res.Lines.Has("a.txt", 5) || !res.Lines.Has("a.txt", 1) {
		t.Errorf("NoMergeBase lines: %v", res.Lines)
	}
	if !reflect.DeepEqual(res.Deleted, []string{"m.txt"}) {
		t.Errorf("NoMergeBase deleted: %v", res.Deleted)
	}

	// Working-tree mode on the feature branch uses merge-base(main, HEAD).
	git(t, dir, "checkout", "-q", "feature")
	res = compute(t, Options{Dir: dir, Base: "main"})
	if res.BaseSHA != fork || res.HeadSHA != git(t, dir, "rev-parse", "HEAD") {
		t.Errorf("worktree shas %s %s", res.BaseSHA, res.HeadSHA)
	}
	if res.Lines.Has("a.txt", 5) || !res.Lines.Has("f.txt", 1) {
		t.Errorf("worktree lines: %v", res.Lines)
	}
}

func TestComputeWorkingTree(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, ".gitignore", "ignored.txt\n")
	write(t, dir, "staged.txt", numbered(4, "s"))
	write(t, dir, "unstaged.txt", numbered(4, "u"))
	write(t, dir, "gone.txt", "g\n")
	base := commit(t, dir, "base")

	write(t, dir, "staged.txt", strings.Replace(numbered(4, "s"), "s2\n", "S2\n", 1))
	git(t, dir, "add", "staged.txt")
	write(t, dir, "unstaged.txt", strings.Replace(numbered(4, "u"), "u4\n", "U4\n", 1))
	write(t, dir, "newstaged.txt", "a\nb\n")
	git(t, dir, "add", "newstaged.txt")
	if err := os.Remove(filepath.Join(dir, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "untracked.txt", "1\n2\n3") // no trailing newline
	write(t, dir, "sub/deep.txt", "x\n")      // untracked in subdir
	write(t, dir, "empty.txt", "")            // zero lines
	write(t, dir, "ignored.txt", "i\n")       // ignored
	write(t, dir, "bin.dat", "ab\x00cd\n")    // binary
	if err := os.Symlink("untracked.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}

	res := compute(t, Options{Dir: dir, Base: base})
	for _, p := range []string{"staged.txt", "unstaged.txt", "newstaged.txt", "untracked.txt", "sub/deep.txt", "ignored.txt", "bin.dat"} {
		if !res.Lines.Has(p, 1) {
			t.Errorf("%s should count as whole-file new", p)
		}
	}
	// A tracked file missing from the working tree keeps every line: the
	// engines may have read it before it went away.
	wantWholeFileNew(t, res, "gone.txt")
	if !reflect.DeepEqual(res.Deleted, []string{"gone.txt"}) {
		t.Errorf("deleted: %v", res.Deleted)
	}
	if res.BaseSHA != base || res.HeadSHA != base {
		t.Errorf("shas %s %s", res.BaseSHA, res.HeadSHA)
	}

	// Running from a subdirectory still yields toplevel-relative paths.
	res2 := compute(t, Options{Dir: filepath.Join(dir, "sub"), Base: base})
	if !res2.Lines.Has("sub/deep.txt", 1) || !res2.Lines.Has("staged.txt", 2) {
		t.Errorf("subdir run: %v", res2.Lines)
	}
}

func TestComputeUntrackedBigFile(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "a", "a\n")
	base := commit(t, dir, "base")
	f, err := os.Create(filepath.Join(dir, "big.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(16<<20 + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	res := compute(t, Options{Dir: dir, Base: base})
	if lines, ok := res.Lines["big.txt"]; !ok || lines != nil || !res.Lines.Has("big.txt", 1) {
		t.Errorf("large file should count as wholly new without materializing its lines: %v", res.Lines)
	}
}

func TestComputeHostileRefs(t *testing.T) {
	needGit(t)
	dir, base, _ := scenarioRepo(t)
	marker := filepath.Join(t.TempDir(), "x")
	for _, o := range []Options{
		{Dir: dir, Base: "--output=" + marker},
		{Dir: dir, Base: base, Head: "--output=" + marker},
		{Dir: dir, Base: "-h"},
		{Dir: dir, Base: base + "\nHEAD"},
		{Dir: dir, Base: base, Head: "a\x00b"},
		{Dir: dir, Base: ""},
		{Dir: ""},
		{Dir: dir, Base: "no-such-ref"},
		{Dir: dir, Base: base, Head: "no-such-ref"},
	} {
		if _, err := Compute(context.Background(), o); err == nil {
			t.Errorf("expected error for %+v", o)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("hostile --output created a file")
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat marker: %v", err)
	}
}

func TestComputeConfigTraps(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir, base, head := scenarioRepo(t)
	write(t, dir, "untracked.txt", "u\n")
	opt := Options{Dir: dir, Base: base}
	optHead := Options{Dir: dir, Base: base, Head: head}
	before := compute(t, opt)
	beforeHead := compute(t, optHead)

	marker := filepath.Join(t.TempDir(), "ran")
	script := filepath.Join(t.TempDir(), "ext.sh")
	if err := writeExecutable(script, []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"diff.noprefix":           "true",
		"diff.mnemonicprefix":     "true",
		"diff.external":           script,
		"diff.renames":            "false",
		"diff.algorithm":          "patience",
		"diff.context":            "9",
		"color.ui":                "always",
		"color.diff":              "always",
		"core.quotepath":          "true",
		"core.fsmonitor":          script,
		"diff.suppressBlankEmpty": "true",
		"diff.srcPrefix":          "x/",
		"diff.dstPrefix":          "y/",
		"diff.relative":           "true",
		"diff.orderFile":          filepath.Join(t.TempDir(), "missing-order"),
		"diff.interHunkContext":   "10",
		"diff.ignoreSubmodules":   "none",
		"diff.indentHeuristic":    "false",
		"core.useReplaceRefs":     "true",
	} {
		git(t, dir, "config", k, v)
	}
	write(t, dir, ".gitattributes", "*.txt diff=evil\n")
	git(t, dir, "config", "diff.evil.textconv", script)
	// .gitattributes itself is untracked and therefore part of the expected set.
	after := compute(t, opt)
	afterHead := compute(t, optHead)
	if _, ok := after.Lines[".gitattributes"]; !ok {
		t.Fatal(".gitattributes should be untracked-new")
	}
	delete(after.Lines, ".gitattributes")
	delete(after.KnownPaths, ".gitattributes")
	if !reflect.DeepEqual(before, after) {
		t.Errorf("worktree result changed:\n%+v\n%+v", before, after)
	}
	if !reflect.DeepEqual(beforeHead, afterHead) {
		t.Errorf("head result changed:\n%+v\n%+v", beforeHead, afterHead)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("external program was executed")
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat marker: %v", err)
	}
}

func TestComputeShallow(t *testing.T) {
	t.Parallel()
	needGit(t)
	src := newRepo(t)
	write(t, src, "a", "1\n")
	commit(t, src, "c1")
	git(t, src, "checkout", "-q", "-b", "feature")
	write(t, src, "b", "1\n")
	commit(t, src, "f1")
	git(t, src, "checkout", "-q", "main")
	write(t, src, "a", "2\n")
	commit(t, src, "c2")

	dst := filepath.Join(t.TempDir(), "clone")
	out, err := exec.Command("git", "clone", "-q", "--depth", "1", "--no-single-branch",
		"file://"+filepath.ToSlash(src), dst).CombinedOutput()
	if err != nil {
		t.Skipf("shallow clone unavailable: %v %s", err, out)
	}
	_, err = Compute(context.Background(), Options{Dir: dst, Base: "origin/main", Head: "origin/feature"})
	if err == nil || !strings.Contains(err.Error(), "too shallow") || !strings.Contains(err.Error(), "fetch") {
		t.Fatalf("want shallow error, got %v", err)
	}
}

func TestComputeUnrelatedHistories(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "a", "1\n")
	commit(t, dir, "c1")
	git(t, dir, "checkout", "-q", "--orphan", "other")
	write(t, dir, "b", "1\n")
	commit(t, dir, "o1")
	_, err := Compute(context.Background(), Options{Dir: dir, Base: "main", Head: "other"})
	if err == nil || !strings.Contains(err.Error(), "no merge base") {
		t.Fatalf("got %v", err)
	}
	// GIT_GRAFT_FILE makes git print a deprecation hint unless advice is off;
	// it must not bury git's own message.
	if strings.Contains(err.Error(), "hint:") {
		t.Errorf("git advice in error: %v", err)
	}
	if res := compute(t, Options{Dir: dir, Base: "main", Head: "other", NoMergeBase: true}); !res.Lines.Has("b", 1) {
		t.Errorf("lines: %v", res.Lines)
	}
}

func TestComputeCancelAndBadGit(t *testing.T) {
	needGit(t)
	dir, base, _ := scenarioRepo(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Compute(ctx, Options{Dir: dir, Base: base}); err == nil {
		t.Error("expected cancellation error")
	}
	if _, err := Compute(context.Background(), Options{Dir: dir, Base: base, GitPath: filepath.Join(dir, "nogit")}); err == nil {
		t.Error("expected error for missing git")
	}
	if _, err := Compute(context.Background(), Options{Dir: t.TempDir(), Base: "main"}); err == nil {
		t.Error("expected error outside a repository")
	} else if !strings.Contains(err.Error(), "not a git repository") {
		t.Errorf("stderr missing from error: %v", err)
	}
}

func TestParseNameStatus(t *testing.T) {
	ns, err := parseNameStatus([]byte("M\x00a\x00D\x00z\x00D\x00b\x00R090\x00o\x00n\x00C100\x00s\x00t\x00A\x00new\x00T\x00ty\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ns.deleted, []string{"b", "z"}) || !reflect.DeepEqual(ns.renames, map[string]string{"o": "n"}) {
		t.Errorf("%v %v", ns.deleted, ns.renames)
	}
	if !reflect.DeepEqual(ns.touched, []string{"a", "n", "new", "t", "ty"}) {
		t.Errorf("touched: %v", ns.touched)
	}
	for _, bad := range []string{"\x00", "M", "R100\x00o\x00", "M\x00/abs\x00", "R1\x00../x\x00y\x00", "R1\x00x\x00/y\x00"} {
		if _, err := parseNameStatus([]byte(bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

// TestParseNameStatusTable pins which status letters count as new-side
// changes. M must be listed: a deletion-only edit is M with no added line.
func TestParseNameStatusTable(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		touched []string
		deleted []string
		renames map[string]string
	}{
		{"added", "A\x00a\x00", []string{"a"}, nil, map[string]string{}},
		{"modified", "M\x00a\x00", []string{"a"}, nil, map[string]string{}},
		{"type changed", "T\x00a\x00", []string{"a"}, nil, map[string]string{}},
		{"deleted", "D\x00a\x00", nil, []string{"a"}, map[string]string{}},
		{"renamed", "R086\x00old\x00new\x00", []string{"new"}, nil, map[string]string{"old": "new"}},
		{"copied", "C075\x00src\x00dst\x00", []string{"dst"}, nil, map[string]string{}},
		{"all", "A\x00a\x00M\x00b\x00T\x00c\x00D\x00d\x00", []string{"a", "b", "c"}, []string{"d"}, map[string]string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ns, err := parseNameStatus([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ns.touched, tc.touched) {
				t.Errorf("touched = %v, want %v", ns.touched, tc.touched)
			}
			if !reflect.DeepEqual(ns.deleted, tc.deleted) {
				t.Errorf("deleted = %v, want %v", ns.deleted, tc.deleted)
			}
			if !reflect.DeepEqual(ns.renames, tc.renames) {
				t.Errorf("renames = %v, want %v", ns.renames, tc.renames)
			}
		})
	}
}

func TestCapWriter(t *testing.T) {
	w := &capWriter{max: 4}
	w.Write([]byte("abc"))
	w.Write([]byte("defg"))
	w.Write([]byte("h"))
	if w.buf.String() != "abcd" {
		t.Errorf("got %q", w.buf.String())
	}
}

func TestComputeCheckoutConversion(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, ".gitattributes", "*.txt text eol=crlf\n")
	write(t, dir, "scan with space/a.txt", "one\ntwo\n")
	base := commit(t, dir, "base")
	git(t, dir, "checkout", "--detach", base)
	if err := os.Remove(filepath.Join(dir, "scan with space", "a.txt")); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "checkout", "--", "scan with space/a.txt")
	res := compute(t, Options{Dir: filepath.Join(dir, "scan with space"), Base: base})
	if res.Prefix != "scan with space/" || res.HeadSHA != base || !res.Lines.Has("scan with space/a.txt", 1) || !res.Lines.Has("scan with space/a.txt", 2) {
		t.Fatalf("converted checkout: %+v", res)
	}
	if _, ok := res.KnownPaths["a.txt"]; !ok {
		t.Errorf("exact relative path missing: %v", res.KnownPaths)
	}
	if _, ok := res.KnownPaths["A.txt"]; ok {
		t.Errorf("unexpected alternate spelling: %v", res.KnownPaths)
	}
}

func TestComputeUnbornHEAD(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	_, err := Compute(context.Background(), Options{Dir: dir, Base: "main"})
	if err == nil || !strings.Contains(err.Error(), `cannot resolve "HEAD"`) {
		t.Fatalf("expected a clear HEAD error, got %v", err)
	}
}
