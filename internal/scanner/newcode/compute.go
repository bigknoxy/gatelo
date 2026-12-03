package newcode

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"gatelo/internal/scanner/model"
)

const (
	maxUntrackedSize = 16 << 20
	binarySniff      = 8000
	maxStderr        = 2048
)

// Options configures Compute.
type Options struct {
	Dir         string // repository working directory. Required.
	Base        string // base ref or commit (e.g. "origin/main"). Required.
	Head        string // analysed commit; "" means the working tree (including uncommitted changes)
	NoMergeBase bool   // false: diff against merge-base(Base, Head-or-HEAD); true: diff against Base itself
	GitPath     string // git executable; "" means "git" from PATH
}

// Result is the outcome of Compute.
type Result struct {
	Lines   model.LineSet
	BaseSHA string            // the commit actually diffed against
	HeadSHA string            // resolved Head, or HEAD's SHA when Head == ""
	Deleted []string          // files deleted since base, sorted
	Renames map[string]string // old path -> new path
}

// hardening holds the git configuration overrides passed to every invocation.
// Each one stops user/repository configuration from changing the output or
// executing a program:
//
//	core.quotepath=off       print non-ASCII path bytes raw instead of octal-quoted
//	                         (-z output is unaffected either way).
//	diff.noprefix=false      a configured "no prefix" would drop a/ b/ from headers.
//	diff.mnemonicprefix=false  would replace a/ b/ with i/ w/ c/ o/.
//	core.fsmonitor=false     prevents running a configured fsmonitor hook/daemon
//	                         when git refreshes status data.
//	diff.external=           clears a configured external diff driver (also
//	                         defeated by --no-ext-diff; belt and braces. It is
//	                         unverified that an empty value is parsed as "unset"
//	                         by every git version, --no-ext-diff is the real guard).
var hardening = []string{
	"-c", "core.quotepath=off",
	"-c", "diff.noprefix=false",
	"-c", "diff.mnemonicprefix=false",
	"-c", "core.fsmonitor=false",
	"-c", "diff.external=",
}

// diffFlags are used for both patch and name-status diffs:
//
//	--no-ext-diff            never run an external diff program (diff.external,
//	                         GIT_EXTERNAL_DIFF, gitattributes diff drivers).
//	--no-textconv            never run textconv filters from gitattributes.
//	--no-color               config color.diff=always must not add escapes.
//	--unified=0              overrides diff.context; no context lines.
//	-M                       rename detection regardless of diff.renames.
//	--src/dst-prefix         fixed a/ b/ prefixes.
//	--diff-algorithm=myers   a configured diff.algorithm changes which lines are
//	                         reported as changed.
//	--ignore-submodules=all  submodule pointers are not lines of code.
var diffFlags = []string{
	"--no-ext-diff", "--no-textconv", "--no-color", "--unified=0", "-M",
	"--src-prefix=a/", "--dst-prefix=b/",
	"--diff-algorithm=myers", "--ignore-submodules=all",
}

type runner struct {
	git string
	dir string
}

// run executes git with the hardening config and returns stdout. Environment:
// GIT_OPTIONAL_LOCKS=0 stops git from taking the index lock to refresh stat
// info (we never write to the repository), GIT_TERMINAL_PROMPT=0 forbids
// credential prompts, LC_ALL=C pins message language and sorting. An inherited
// GIT_EXTERNAL_DIFF is removed.
func (r runner) run(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"-C", r.dir}, hardening...)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, r.git, full...)
	env := make([]string, 0, len(os.Environ())+3)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "GIT_EXTERNAL_DIFF=") {
			continue
		}
		env = append(env, e)
	}
	cmd.Env = append(env, "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	var stdout bytes.Buffer
	stderr := &capWriter{max: maxStderr + 1}
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr.buf.String())
		if len(msg) > maxStderr {
			msg = msg[:maxStderr] + "..."
		}
		if msg != "" {
			return nil, fmt.Errorf("git %s: %w: %s", args[0], err, msg)
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return stdout.Bytes(), nil
}

type capWriter struct {
	buf bytes.Buffer
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		w.buf.Write(p[:room])
	}
	return len(p), nil
}

func validRef(name, ref string, required bool) error {
	if ref == "" {
		if required {
			return fmt.Errorf("newcode: %s is required", name)
		}
		return nil
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("newcode: %s %q must not start with '-'", name, ref)
	}
	if strings.ContainsAny(ref, "\x00\n\r") {
		return fmt.Errorf("newcode: %s contains a NUL or newline", name)
	}
	return nil
}

func (r runner) resolve(ctx context.Context, ref string) (string, error) {
	out, err := r.run(ctx, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("newcode: cannot resolve %q: %w", ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Compute returns the lines added or changed relative to the base.
func Compute(ctx context.Context, opt Options) (*Result, error) {
	if opt.Dir == "" {
		return nil, errors.New("newcode: Dir is required")
	}
	if err := validRef("Base", opt.Base, true); err != nil {
		return nil, err
	}
	if err := validRef("Head", opt.Head, false); err != nil {
		return nil, err
	}
	git := opt.GitPath
	if git == "" {
		git = "git"
	}
	r := runner{git: git, dir: opt.Dir}

	baseSHA, err := r.resolve(ctx, opt.Base)
	if err != nil {
		return nil, err
	}
	headRef := opt.Head
	if headRef == "" {
		headRef = "HEAD"
	}
	headSHA, err := r.resolve(ctx, headRef)
	if err != nil {
		return nil, err
	}
	if !opt.NoMergeBase {
		mb, err := r.mergeBase(ctx, baseSHA, headSHA)
		if err != nil {
			return nil, err
		}
		baseSHA = mb
	}

	sides := []string{baseSHA}
	if opt.Head != "" {
		sides = append(sides, headSHA)
	}
	sides = append(sides, "--")

	patchArgs := append(append([]string{"diff"}, diffFlags...), sides...)
	patch, err := r.run(ctx, patchArgs...)
	if err != nil {
		return nil, fmt.Errorf("newcode: diff: %w", err)
	}
	lines, err := ParseDiff(bytes.NewReader(patch))
	if err != nil {
		return nil, err
	}

	nsArgs := append([]string{"diff", "--name-status", "-M", "-z", "--no-ext-diff",
		"--no-textconv", "--no-color", "--ignore-submodules=all"}, sides...)
	ns, err := r.run(ctx, nsArgs...)
	if err != nil {
		return nil, fmt.Errorf("newcode: diff --name-status: %w", err)
	}
	deleted, renames, err := parseNameStatus(ns)
	if err != nil {
		return nil, err
	}

	if opt.Head == "" {
		if err := r.addUntracked(ctx, lines); err != nil {
			return nil, err
		}
	}
	return &Result{Lines: lines, BaseSHA: baseSHA, HeadSHA: headSHA, Deleted: deleted, Renames: renames}, nil
}

func (r runner) mergeBase(ctx context.Context, a, b string) (string, error) {
	out, err := r.run(ctx, "merge-base", a, b)
	if err == nil {
		if sha := strings.TrimSpace(string(out)); sha != "" {
			return sha, nil
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if sh, serr := r.run(ctx, "rev-parse", "--is-shallow-repository"); serr == nil && strings.TrimSpace(string(sh)) == "true" {
		return "", errors.New("newcode: no merge base found: the history is too shallow; fetch more history (for example `git fetch --unshallow` or a larger --depth) and retry")
	}
	if err != nil {
		return "", fmt.Errorf("newcode: no merge base found: %w", err)
	}
	return "", errors.New("newcode: no merge base found between base and head")
}

// parseNameStatus parses `git diff --name-status -M -z` output.
func parseNameStatus(b []byte) ([]string, map[string]string, error) {
	var deleted []string
	renames := map[string]string{}
	toks := strings.Split(string(b), "\x00")
	if n := len(toks); n > 0 && toks[n-1] == "" {
		toks = toks[:n-1]
	}
	for i := 0; i < len(toks); {
		st := toks[i]
		i++
		if st == "" {
			return nil, nil, errors.New("newcode: malformed name-status output")
		}
		switch st[0] {
		case 'R', 'C':
			if i+1 >= len(toks) {
				return nil, nil, errors.New("newcode: truncated name-status output")
			}
			oldP, newP := toks[i], toks[i+1]
			i += 2
			if err := checkPath(oldP); err != nil {
				return nil, nil, fmt.Errorf("newcode: name-status: %w", err)
			}
			if err := checkPath(newP); err != nil {
				return nil, nil, fmt.Errorf("newcode: name-status: %w", err)
			}
			if st[0] == 'R' {
				renames[oldP] = newP
			}
		default:
			if i >= len(toks) {
				return nil, nil, errors.New("newcode: truncated name-status output")
			}
			p := toks[i]
			i++
			if err := checkPath(p); err != nil {
				return nil, nil, fmt.Errorf("newcode: name-status: %w", err)
			}
			if st[0] == 'D' {
				deleted = append(deleted, p)
			}
		}
	}
	sort.Strings(deleted)
	return deleted, renames, nil
}

// addUntracked adds every line of every untracked, non-ignored regular text
// file to the set.
func (r runner) addUntracked(ctx context.Context, set model.LineSet) error {
	topOut, err := r.run(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return fmt.Errorf("newcode: %w", err)
	}
	top := strings.TrimRight(string(topOut), "\n")
	out, err := r.run(ctx, "ls-files", "--others", "--exclude-standard", "--full-name", "-z")
	if err != nil {
		return fmt.Errorf("newcode: %w", err)
	}
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" || strings.HasSuffix(p, "/") || checkPath(p) != nil {
			continue
		}
		n, ok := countFileLines(filepath.Join(top, filepath.FromSlash(p)))
		if !ok {
			continue
		}
		for l := 1; l <= n; l++ {
			set.Add(p, l)
		}
	}
	return nil
}

// countFileLines returns the number of lines of a regular text file, or false
// if it is a symlink, not regular, over the size limit, binary or unreadable.
func countFileLines(path string) (int, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxUntrackedSize {
		return 0, false
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	head, _ := br.Peek(binarySniff)
	if bytes.IndexByte(head, 0) >= 0 {
		return 0, false
	}
	n := 0
	var last byte = '\n'
	buf := make([]byte, 64<<10)
	for {
		k, err := br.Read(buf)
		if k > 0 {
			n += bytes.Count(buf[:k], []byte{'\n'})
			last = buf[k-1]
		}
		if err != nil {
			if err != io.EOF {
				return 0, false
			}
			break
		}
	}
	if last != '\n' {
		n++
	}
	return n, true
}
