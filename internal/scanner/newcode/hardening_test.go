package newcode

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestGitEnv(t *testing.T) {
	for _, kv := range [][2]string{
		{"PATH", "/bin"},
		{"HOME", "/runner/home"},
		{"GIT_DIR", "/decoy/.git"},
		{"GIT_OBJECT_DIRECTORY", "/decoy/objects"},
		{"GIT_ALTERNATE_OBJECT_DIRECTORIES", "/decoy/objects"},
		{"GIT_CONFIG_PARAMETERS", "'diff.relative'='true'"},
		{"GIT_CONFIG_GLOBAL", "/runner/gitconfig"},
		{"GIT_CONFIG_SYSTEM", "/runner/system"},
		{"GIT_CONFIG_NOSYSTEM", "0"},
		{"GIT_EXTERNAL_DIFF", "/decoy/diff"},
		{"GITHUB_SHA", "abc"},
		{"LC_ALL", "de_DE"},
	} {
		t.Setenv(kv[0], kv[1])
	}
	p := privateRepo{base: filepath.Join(t.TempDir(), "private")}
	want := []string{
		"LC_ALL=C",
		"LANG=C",
		"HOME=" + p.home(),
		"XDG_CONFIG_HOME=" + p.xdg(),
		"TMPDIR=" + p.tmp(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + p.config(),
		"GIT_CONFIG_SYSTEM=" + p.config(),
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_GRAFT_FILE=" + os.DevNull,
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_OBJECT_DIRECTORY=/real/objects",
		"PATH=/bin",
	}
	if runtime.GOOS == "windows" {
		want = append(want, "TEMP="+p.tmp(), "TMP="+p.tmp(), "USERPROFILE="+p.home())
		for _, key := range windowsEnv {
			if v, ok := os.LookupEnv(key); ok {
				want = append(want, key+"="+v)
			}
		}
	}
	if got := gitEnv(p, "/real/objects"); !reflect.DeepEqual(got, want) {
		t.Errorf("gitEnv:\n got %q\nwant %q", got, want)
	}
}

// addedLineRepo commits a.go at base and an added line 2 on top.
func addedLineRepo(t *testing.T) (dir, base, head string) {
	t.Helper()
	dir = newRepo(t)
	write(t, dir, "a.go", "package a\n")
	base = commit(t, dir, "base")
	write(t, dir, "a.go", "package a\nconst k = 1\n")
	head = commit(t, dir, "add line")
	return dir, base, head
}

// wantAddedLine computes in working-tree and in commit mode and requires line
// 2 of a.go to be new in both.
func wantAddedLine(t *testing.T, dir, base, head string) {
	t.Helper()
	for _, opt := range []Options{{Dir: dir, Base: base}, {Dir: dir, Base: base, Head: head}} {
		res := compute(t, opt)
		if !res.Lines.Intersects("a.go", 2, 2) {
			t.Errorf("Head=%q: added line hidden: %v", opt.Head, res.Lines)
		}
	}
}

func TestComputeIgnoresReplaceRefs(t *testing.T) {
	needGit(t)
	for _, tc := range []struct {
		name    string
		replace func(t *testing.T, dir, base, head string)
	}{
		{"base replaced by head", func(t *testing.T, dir, base, head string) {
			git(t, dir, "replace", base, head)
		}},
		{"base replaced by parentless copy of head", func(t *testing.T, dir, base, head string) {
			git(t, dir, "replace", base, git(t, dir, "commit-tree", head+"^{tree}", "-m", "fake"))
		}},
		{"head replaced by copy of base", func(t *testing.T, dir, base, head string) {
			git(t, dir, "replace", head, git(t, dir, "commit-tree", base+"^{tree}", "-p", base, "-m", "fake"))
		}},
		{"replace refs enabled in config", func(t *testing.T, dir, base, head string) {
			git(t, dir, "config", "core.useReplaceRefs", "true")
			git(t, dir, "replace", base, head)
		}},
		{"replace ref base from the environment", func(t *testing.T, dir, base, head string) {
			git(t, dir, "update-ref", "refs/hidden/"+base, head)
			t.Setenv("GIT_REPLACE_REF_BASE", "refs/hidden/")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, base, head := addedLineRepo(t)
			tc.replace(t, dir, base, head)
			wantAddedLine(t, dir, base, head)
		})
	}
}

// A grafts file can give any commit other parents. Giving base and head one
// shared parentless parent with head's tree makes that commit the merge base,
// and the diff from it to head is empty.
func TestComputeIgnoresGrafts(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir, base, head := addedLineRepo(t)
	fake := git(t, dir, "commit-tree", head+"^{tree}", "-m", "fake")
	grafts := fmt.Sprintf("%s %s\n%s %s\n", head, fake, base, fake)
	if err := os.WriteFile(filepath.Join(dir, ".git", "info", "grafts"), []byte(grafts), 0o644); err != nil {
		t.Fatal(err)
	}
	if mb := git(t, dir, "-c", "advice.graftFileDeprecated=false", "merge-base", base, head); mb != fake {
		t.Fatalf("grafts not honoured by plain git: merge-base %s, want %s", mb, fake)
	}
	wantAddedLine(t, dir, base, head)
}

// Variables such as GIT_DIR in the inherited environment must not choose the
// repository, its refs or its objects.
func TestComputeIgnoresInheritedGitEnv(t *testing.T) {
	needGit(t)
	dir, base, head := addedLineRepo(t)
	git(t, dir, "branch", "-q", "target", base)
	decoy := filepath.Join(t.TempDir(), "decoy.git")
	if out, err := exec.Command("git", "clone", "-q", "--mirror", dir, decoy).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	git(t, decoy, "update-ref", "refs/heads/target", head)
	t.Setenv("GIT_DIR", decoy)
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.bare")
	t.Setenv("GIT_CONFIG_VALUE_0", "false")
	res := compute(t, Options{Dir: dir, Base: "target", Head: head})
	if res.BaseSHA != base || !res.Lines.Intersects("a.go", 2, 2) {
		t.Errorf("base %s (want %s), lines %v", res.BaseSHA, base, res.Lines)
	}
}

// The committed diff does not depend on the directory Compute starts in or on
// diff.relative, in either mode.
func TestComputeSubdirectoryIgnoresDiffRelative(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "sub/a.go", "package sub\n")
	write(t, dir, "top.go", "package top\n")
	base := commit(t, dir, "base")
	write(t, dir, "sub/a.go", "package sub\nconst k = 1\n")
	write(t, dir, "top.go", "package top\nconst k = 1\n")
	head := commit(t, dir, "add lines")
	sub := filepath.Join(dir, "sub")
	opts := []Options{{Dir: sub, Base: base}, {Dir: sub, Base: base, Head: head}}
	var before []*Result
	for _, opt := range opts {
		before = append(before, compute(t, opt))
	}
	git(t, dir, "config", "diff.relative", "true")
	for i, opt := range opts {
		res := compute(t, opt)
		for _, p := range []string{"sub/a.go", "top.go"} {
			if !res.Lines.Intersects(p, 2, 2) {
				t.Errorf("Head=%q: %s line 2 not new: %v", opt.Head, p, res.Lines)
			}
		}
		if !reflect.DeepEqual(res, before[i]) {
			t.Errorf("Head=%q: diff.relative changed the result:\n%+v\n%+v", opt.Head, before[i], res)
		}
	}
	if res := compute(t, opts[0]); res.Prefix != "sub/" || !hasKey(res.KnownPaths, "a.go") {
		t.Errorf("prefix %q known %v", res.Prefix, res.KnownPaths)
	}
}

func hasKey(m map[string]struct{}, k string) bool {
	_, ok := m[k]
	return ok
}

// With core.worktree pointing at another directory, git reading the checkout's
// configuration would describe that directory instead of the scanned one. The
// configuration is not read, so the uncommitted line in the scanned a.go is
// still seen.
func TestComputeIgnoresForeignWorktree(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir, base, _ := addedLineRepo(t)
	write(t, dir, "a.go", "package a\nconst k = 1\nconst uncommitted = 2\n")
	decoy := t.TempDir()
	write(t, decoy, "a.go", "package a\nconst k = 1\n")
	write(t, decoy, ".git", "gitdir: "+filepath.Join(dir, ".git")+"\n")
	git(t, dir, "config", "core.worktree", decoy)
	wantWholeFileNew(t, compute(t, Options{Dir: dir, Base: base}), "a.go")
}

// A file whose committed lines are new, then missing or unreadable when
// Compute compares the checkout, keeps all of its lines.
func TestComputeMissingAtCompareKeepsLines(t *testing.T) {
	t.Parallel()
	needGit(t)
	t.Run("removed", func(t *testing.T) {
		dir, base, head := addedLineRepo(t)
		if err := os.Remove(filepath.Join(dir, "a.go")); err != nil {
			t.Fatal(err)
		}
		res := compute(t, Options{Dir: dir, Base: base})
		wantWholeFileNew(t, res, "a.go")
		if !reflect.DeepEqual(res.Deleted, []string{"a.go"}) || res.HeadSHA != head {
			t.Errorf("deleted %v head %s", res.Deleted, res.HeadSHA)
		}
	})
	t.Run("parent replaced by a file", func(t *testing.T) {
		dir := newRepo(t)
		write(t, dir, "d/a.go", "package a\n")
		base := commit(t, dir, "base")
		write(t, dir, "d/a.go", "package a\nconst k = 1\n")
		commit(t, dir, "add line")
		if err := os.RemoveAll(filepath.Join(dir, "d")); err != nil {
			t.Fatal(err)
		}
		write(t, dir, "d", "not a directory\n")
		res := compute(t, Options{Dir: dir, Base: base})
		wantWholeFileNew(t, res, "d/a.go")
	})
}

func blobID(content string) string {
	sum := sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(content), content)))
	return hex.EncodeToString(sum[:])
}

// matchesBlob must judge the file that Lstat described: a path swapped for a
// symlink or another file in between does not match, even when the new target
// holds the expected bytes.
func TestMatchesBlobRejectsSwappedPath(t *testing.T) {
	const old, want = "old content\n", "new content\n"
	for _, tc := range []struct {
		name string
		swap func(t *testing.T, dir string)
	}{
		{"none", nil},
		{"symlink", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "a")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("b", filepath.Join(dir, "a")); err != nil {
				if runtime.GOOS == "windows" {
					t.Skip("symlinks unavailable:", err)
				}
				t.Fatal(err)
			}
		}},
		{"rename", func(t *testing.T, dir string) {
			if err := os.Rename(filepath.Join(dir, "b"), filepath.Join(dir, "a")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "a", old)
			write(t, dir, "b", want)
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			info, err := root.Lstat("a")
			if err != nil {
				t.Fatal(err)
			}
			if tc.swap == nil {
				if !matchesBlob(context.Background(), root, "a", info, blobID(old)) || matchesBlob(context.Background(), root, "a", info, blobID(want)) {
					t.Error("unswapped file judged wrongly")
				}
				return
			}
			tc.swap(t, dir)
			if matchesBlob(context.Background(), root, "a", info, blobID(want)) {
				t.Error("swapped path matched the blob")
			}
		})
	}
}

// A touched path without an added line is present with an empty set.
func TestComputeTouchedPathsWithoutLines(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "old.pfx", numbered(20, "bundle"))
	write(t, dir, "same.pfx", "unchanged\n")
	base := commit(t, dir, "base")
	git(t, dir, "mv", "old.pfx", "new.pfx")
	write(t, dir, "empty.pfx", "")
	head := commit(t, dir, "rename and add empty")
	for _, opt := range []Options{{Dir: dir, Base: base}, {Dir: dir, Base: base, Head: head}} {
		res := compute(t, opt)
		for _, p := range []string{"new.pfx", "empty.pfx"} {
			if lines, ok := res.Lines[p]; !ok || lines == nil || len(lines) != 0 || !res.Lines.Intersects(p, 0, 0) {
				t.Errorf("Head=%q: %s: present=%t lines=%v", opt.Head, p, ok, lines)
			}
		}
		if res.Lines.Intersects("same.pfx", 0, 0) || res.Lines.Intersects("new.pfx", 1, 20) {
			t.Errorf("Head=%q: unchanged content counted as new: %v", opt.Head, res.Lines)
		}
		if !reflect.DeepEqual(res.Renames, map[string]string{"old.pfx": "new.pfx"}) {
			t.Errorf("renames %v", res.Renames)
		}
	}
}

// Header prefix configuration must not move an added line to another path.
// diff.noprefix wins over the other three in git, so each is set alone. The
// file lives under b/, which a parser that strips "b/" from an unprefixed
// header would also misplace.
func TestComputeIgnoresDiffPrefixConfig(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, cfg := range [][2]string{
		{"diff.noprefix", "true"},
		{"diff.mnemonicPrefix", "true"},
		{"diff.srcPrefix", "x/"},
		{"diff.dstPrefix", "y/"},
	} {
		t.Run(cfg[0], func(t *testing.T) {
			dir := newRepo(t)
			write(t, dir, "b/a.go", "package a\n")
			base := commit(t, dir, "base")
			write(t, dir, "b/a.go", "package a\nconst k = 1\n")
			head := commit(t, dir, "add line")
			git(t, dir, "config", cfg[0], cfg[1])
			for _, opt := range []Options{{Dir: dir, Base: base}, {Dir: dir, Base: base, Head: head}} {
				res := compute(t, opt)
				if !res.Lines.Intersects("b/a.go", 2, 2) {
					t.Errorf("Head=%q: added line hidden: %v", opt.Head, res.Lines)
				}
			}
		})
	}
}
