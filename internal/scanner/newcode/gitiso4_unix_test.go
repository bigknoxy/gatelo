//go:build unix

package newcode

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A loose ref that is a symbolic link is an error, whatever it leads to: the
// packed value must not take its place.
func TestGitIsolationSymlinkedLooseRef(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, target := range []string{"nowhere", "refs/heads/other", "OTHER", "../../../../outside"} {
		t.Run(strings.ReplaceAll(target, "/", "_"), func(t *testing.T) {
			dir := newRepo(t)
			write(t, dir, "a.txt", "a\n")
			first := commit(t, dir, "first")
			write(t, dir, "a.txt", "a\nb\n")
			second := commit(t, dir, "second")
			git(t, dir, "branch", "-q", "other", second)
			write(t, dir, ".git/packed-refs", first+" refs/heads/base\n")
			if err := os.Symlink(target, filepath.Join(dir, ".git", "refs", "heads", "base")); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"base", "refs/heads/base"} {
				wantComputeError(t, Options{Dir: dir, Base: name}, "symbolic link")
			}
		})
	}
}

// The parent is checked again for the directory that was in fact created.
func TestGitIsolationPopulateChecksParent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "parent")
	base := filepath.Join(parent, "base")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o770); err != nil {
		t.Fatal(err)
	}
	p := privateRepo{base: base}
	if err := p.populate(40, nil, nil); err == nil || !strings.Contains(err.Error(), "set TMPDIR to a private directory") {
		t.Fatalf("expected rejection of the parent, got %v", err)
	}
}

// Check that another user's directory is rejected even with a private mode.
func TestGitIsolationScratchParentOwner(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	stat := *info.Sys().(*syscall.Stat_t)
	stat.Uid = foreignUID(stat.Uid)
	if !trustedAncestor(info, nil) || trustedAncestor(statWithUID{info, stat}, nil) {
		t.Fatal("expected rejection of a directory owned by a different unprivileged user")
	}
}

// With a linked worktree the common directory lies outside both the worktree
// and its git directory, and is still part of the analysed repository.
func TestGitIsolationScratchInCommonDirectory(t *testing.T) {
	needGit(t)
	dir, base, _ := isoRepo(t, "sha1")
	linked := filepath.Join(t.TempDir(), "linked")
	git(t, dir, "worktree", "add", "-q", "--detach", linked)
	tmp := filepath.Join(dir, ".git", "scratch")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	wantComputeError(t, Options{Dir: linked, Base: base}, "lies inside the analysed repository")
}
