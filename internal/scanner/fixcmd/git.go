package fixcmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// gitBase are the arguments of every git call: no hooks, no fsmonitor, no
// pager, no external diff drivers, and no replace refs (refs/replace/* in the
// shared object store, writable by the test command, could otherwise swap
// the objects diff-tree and commit-tree read).
var gitBase = []string{"git", "-c", "core.hooksPath=" + os.DevNull, "-c", "core.fsmonitor=false", "--no-pager", "--no-replace-objects"}

type git struct {
	x   Exec
	env []string
}

func (g git) run(ctx context.Context, dir string, args ...string) (string, error) {
	r, err := g.x.Run(ctx, Cmd{Dir: dir, Argv: append(append([]string{}, gitBase...), args...), Env: g.env, Timeout: 2 * time.Minute, MaxOut: 16 << 20})
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	if r.ExitCode != 0 {
		return "", fmt.Errorf("git %s: exit %d: %s", args[0], r.ExitCode, firstLine(r.Stderr))
	}
	if r.Truncated {
		return "", fmt.Errorf("git %s: output too large", args[0])
	}
	return r.Stdout, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// worktree is a detached checkout of HEAD in a temp directory.
type worktree struct {
	g      git
	repo   string // source repo top level
	tmp    string // temp directory holding the checkout
	Top    string // checkout top level
	Dir    string // checkout directory matching the scan root
	prefix string // scan root relative to the repo top level, "" or "sub/"
	// Base is the commit checked out, recorded at creation. Tree is the
	// tree of the staged fix, recorded when the path guard reads it. Patch
	// and the PR commit use these, so a later step (the re-scan or the test
	// command) that moves HEAD or rewrites files cannot change what is
	// published.
	Base string
	Tree string
}

// addWorktree creates a worktree of HEAD for the repo containing root. The
// caller must call Remove.
func addWorktree(ctx context.Context, g git, root, tmpRoot string) (*worktree, error) {
	top, err := g.run(ctx, root, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	top = strings.TrimSpace(top)
	pre, err := g.run(ctx, root, "rev-parse", "--show-prefix")
	if err != nil {
		return nil, err
	}
	pre = strings.TrimSpace(pre)
	tmp, err := os.MkdirTemp(tmpRoot, "gatelo-fix-")
	if err != nil {
		return nil, err
	}
	w := &worktree{g: g, repo: top, tmp: tmp, Top: filepath.Join(tmp, "wt"), prefix: pre}
	w.Dir = filepath.Join(w.Top, filepath.FromSlash(pre))
	if _, err := g.run(ctx, top, "worktree", "add", "--detach", "--quiet", w.Top, "HEAD"); err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	base, err := g.run(ctx, w.Top, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		w.Remove()
		return nil, err
	}
	w.Base = strings.TrimSpace(base)
	return w, nil
}

// Remove deletes the worktree and its registration. It uses its own context
// so that it still runs after cancellation.
func (w *worktree) Remove() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := w.g.run(ctx, w.repo, "worktree", "remove", "--force", w.Top)
	if rerr := os.RemoveAll(w.tmp); err == nil {
		err = rerr
	}
	if _, perr := w.g.run(ctx, w.repo, "worktree", "prune"); err == nil {
		err = perr
	}
	return err
}

// Change is one path changed in the worktree, relative to the repo top level.
type Change struct {
	Status  string // M, A, D, T, ...
	Path    string
	OldMode string
	NewMode string
	Added   int
	Deleted int
	Binary  bool
}

// Changes stages everything in the worktree (in its own index) and returns the
// staged changes against HEAD with renames disabled, so a rename is a delete
// plus an add and both paths are checked.
func (w *worktree) Changes(ctx context.Context) ([]Change, error) {
	if _, err := w.g.run(ctx, w.Top, "add", "-A", "--force"); err != nil {
		return nil, err
	}
	tree, err := w.g.run(ctx, w.Top, "write-tree")
	if err != nil {
		return nil, err
	}
	w.Tree = strings.TrimSpace(tree)
	raw, err := w.g.run(ctx, w.Top, "diff-tree", "-r", "--no-renames", "--no-ext-diff", "--raw", "-z", "--no-abbrev", w.Base, w.Tree)
	if err != nil {
		return nil, err
	}
	var out []Change
	idx := map[string]int{}
	parts := strings.Split(raw, "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		meta := strings.Fields(strings.TrimPrefix(parts[i], ":"))
		if len(meta) < 5 {
			return nil, fmt.Errorf("unexpected git diff output")
		}
		idx[parts[i+1]] = len(out)
		out = append(out, Change{Status: meta[4][:1], Path: parts[i+1], OldMode: meta[0], NewMode: meta[1]})
	}
	num, err := w.g.run(ctx, w.Top, "diff-tree", "-r", "--no-renames", "--no-ext-diff", "--numstat", "-z", w.Base, w.Tree)
	if err != nil {
		return nil, err
	}
	for _, rec := range strings.Split(num, "\x00") {
		if rec == "" {
			continue
		}
		f := strings.SplitN(rec, "\t", 3)
		if len(f) != 3 {
			return nil, fmt.Errorf("unexpected git numstat output")
		}
		i, ok := idx[f[2]]
		if !ok {
			return nil, fmt.Errorf("numstat names a path the raw diff does not")
		}
		if f[0] == "-" {
			out[i].Binary = true
			continue
		}
		a, e1 := strconv.Atoi(f[0])
		d, e2 := strconv.Atoi(f[1])
		if e1 != nil || e2 != nil {
			return nil, fmt.Errorf("unexpected git numstat counts")
		}
		out[i].Added, out[i].Deleted = a, d
	}
	return out, nil
}

// Patch returns the staged diff as a unified diff.
func (w *worktree) Patch(ctx context.Context) (string, error) {
	if w.Base == "" || w.Tree == "" {
		return "", errors.New("no verified tree recorded")
	}
	return w.g.run(ctx, w.Top, "diff-tree", "-p", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", w.Base, w.Tree)
}

// Rel converts a scan-root relative path to a repo-top relative one.
func (w *worktree) Rel(p string) string { return path.Join(w.prefix, p) }
