package newcode

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"gatelo/internal/scanner/model"
)

const (
	maxStderr = 2048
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
	// Lines holds the new lines per path relative to the Git top level. A nil
	// set means whole-file new; an empty set means the path was touched (added,
	// renamed, copied or changed in type) without a specific new line.
	Lines      model.LineSet
	KnownPaths map[string]struct{} // exact worktree paths, relative to the scan root (working-tree mode only)
	Prefix     string              // scan root relative to the Git top level, including trailing slash (working-tree mode only)
	BaseSHA    string              // the commit actually diffed against
	HeadSHA    string              // resolved Head, or HEAD's SHA when Head == ""
	Deleted    []string            // files deleted since base or missing from the working tree, sorted (informational: a missing file is also whole-file new in Lines)
	Renames    map[string]string   // old path -> new path
}

// hardening holds the git options passed to every invocation, ahead of the
// subcommand. Command-line -c has the highest precedence of any configuration
// source, so each entry below overrides user, system and repository
// configuration that could change the output or execute a program:
//
//	--no-replace-objects       ignore refs/replace/*: a replace ref can give the
//	                           base or head commit another tree or other parents,
//	                           which hides added lines (see also gitEnv).
//	core.useReplaceRefs=false  the same, as configuration.
//	core.commitGraph=false     read parents from the commit objects themselves,
//	                           not from the commit-graph file, a cache under
//	                           .git/objects/info that git does not check against
//	                           the objects.
//	core.quotepath=off         print non-ASCII path bytes raw instead of
//	                           octal-quoted (-z output is unaffected either way;
//	                           ParseDiff also accepts quoted paths).
//	core.fsmonitor=false       never run a configured fsmonitor hook or daemon.
//	diff.noprefix=false, diff.mnemonicPrefix=false, diff.srcPrefix=a/,
//	diff.dstPrefix=b/          header prefixes; --src-prefix and --dst-prefix
//	                           below already override all four.
//	diff.relative=false        a relative diff drops every path outside the
//	                           current directory and strips the prefix from the
//	                           rest (also --no-relative, and Compute runs from
//	                           the top level).
//	diff.external=             clears a configured external diff driver;
//	                           --no-ext-diff is the real guard.
//	core.attributesFile=<null>, diff.default.binary=false
//	                           no user attributes file, and files without a diff
//	                           attribute are text whatever their content or size:
//	                           --numstat ignores --text (see diffArgs).
//	advice.graftFileDeprecated=false
//	                           gitEnv points GIT_GRAFT_FILE at the null device,
//	                           and git would print a deprecation hint ahead of
//	                           the real error in every failure message.
var hardening = []string{
	"--no-replace-objects",
	"-c", "core.useReplaceRefs=false",
	"-c", "core.commitGraph=false",
	"-c", "core.quotepath=off",
	"-c", "core.fsmonitor=false",
	"-c", "diff.noprefix=false",
	"-c", "diff.mnemonicPrefix=false",
	"-c", "diff.srcPrefix=a/",
	"-c", "diff.dstPrefix=b/",
	"-c", "diff.relative=false",
	"-c", "diff.external=",
	"-c", "core.attributesFile=" + os.DevNull,
	"-c", "diff.default.binary=false",
	"-c", "advice.graftFileDeprecated=false",
}

// diffFlags are used for the patch diff: --unified=0 and commonDiffFlags,
// which the numstat diff shares. Each flag overrides the configuration of the
// same name:
//
//	--no-ext-diff            never run an external diff program (diff.external,
//	                         GIT_EXTERNAL_DIFF, gitattributes diff drivers).
//	--no-textconv            never run textconv filters from gitattributes.
//	--no-color               color.diff=always must not add escapes.
//	--text                   emits hunks even for files marked or detected as
//	                         binary (attributes, core.bigFileThreshold).
//	--unified=0              overrides diff.context; no context lines.
//	--inter-hunk-context=0   overrides diff.interHunkContext (ParseDiff also
//	                         handles context lines).
//	-M                       rename detection regardless of diff.renames.
//	--no-relative            paths from the top level whatever diff.relative and
//	                         the current directory say.
//	--src/dst-prefix         fixed a/ b/ prefixes (diff.noprefix,
//	                         diff.mnemonicPrefix, diff.srcPrefix, diff.dstPrefix).
//	-O<null device>          an empty order file instead of diff.orderFile (the
//	                         order does not change the line set, but a missing
//	                         order file makes git fail).
//	--diff-algorithm=myers   overrides diff.algorithm and diff driver algorithms.
//	--ignore-submodules=all  submodule pointers are not lines of code
//	                         (diff.ignoreSubmodules).
//	--submodule=short        overrides diff.submodule: "log" would replace the
//	                         record of a submodule that changed type.
//
// diff.suppressBlankEmpty only changes context lines, of which there are none.
// diff.indentHeuristic and the algorithm can move an added line among
// identical lines, but no line that exists nowhere in the base can be matched.
var diffFlags = append([]string{"--unified=0"}, commonDiffFlags...)

var commonDiffFlags = []string{
	"--no-ext-diff", "--no-textconv", "--no-color", "--text",
	"--inter-hunk-context=0", "-M", "--no-relative",
	"--src-prefix=a/", "--dst-prefix=b/", "-O" + os.DevNull,
	"--diff-algorithm=myers", "--ignore-submodules=all", "--submodule=short",
}

// nameStatusFlags are used for the name-status diff, with the same meaning as
// in diffFlags.
var nameStatusFlags = []string{
	"--name-status", "-M", "-z", "--no-ext-diff", "--no-textconv", "--no-color",
	"--no-relative", "-O" + os.DevNull, "--ignore-submodules=all",
}

// keptGitEnv lists the only inherited GIT_* variables passed to git. They
// choose which configuration files of the runner are read; they cannot be
// set by the analysed repository, and every setting that changes the output
// is overridden on the command line anyway.
var keptGitEnv = map[string]bool{
	"GIT_CONFIG_GLOBAL":   true,
	"GIT_CONFIG_SYSTEM":   true,
	"GIT_CONFIG_NOSYSTEM": true,
}

// gitEnv returns the environment for git. Every inherited GIT_* variable
// except keptGitEnv is dropped, including GIT_DIR, GIT_WORK_TREE,
// GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY, GIT_ALTERNATE_OBJECT_DIRECTORIES,
// GIT_COMMON_DIR, GIT_REPLACE_REF_BASE, GIT_SHALLOW_FILE, GIT_ATTR_SOURCE,
// GIT_EXTERNAL_DIFF, GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT,
// GIT_CONFIG_KEY_* and GIT_CONFIG_VALUE_*. Names are compared case-insensitively
// because Windows environment names are. Then:
//
//	GIT_NO_REPLACE_OBJECTS=1   ignore refs/replace/*.
//	GIT_GRAFT_FILE=<null>      ignore .git/info/grafts, which can give any commit
//	                           other parents. Replace-object switches do not
//	                           cover grafts.
//	GIT_OPTIONAL_LOCKS=0       no index lock to refresh stat data; we never
//	                           write to the repository.
//	GIT_TERMINAL_PROMPT=0      no credential prompts.
//	LC_ALL=C                   fixed message language and sorting.
func gitEnv(environ []string) []string {
	env := make([]string, 0, len(environ)+5)
	for _, e := range environ {
		key, _, _ := strings.Cut(e, "=")
		key = strings.ToUpper(key)
		if strings.HasPrefix(key, "GIT_") && !keptGitEnv[key] {
			continue
		}
		env = append(env, e)
	}
	return append(env,
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_GRAFT_FILE="+os.DevNull,
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	)
}

type runner struct {
	git string
	dir string
}

// run executes git from r.dir with the hardening options and the gitEnv
// environment, and returns stdout.
func (r runner) run(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"-C", r.dir}, hardening...)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, r.git, full...)
	// No system attributes file, for the same reason as core.attributesFile.
	cmd.Env = append(gitEnv(os.Environ()), "GIT_ATTR_NOSYSTEM=1")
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
		name := subcommand(args)
		if msg != "" {
			return nil, fmt.Errorf("git %s: %w: %s", name, err, msg)
		}
		return nil, fmt.Errorf("git %s: %w", name, err)
	}
	return stdout.Bytes(), nil
}

// subcommand returns the first argument that is not a global option.
func subcommand(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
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
//
// A path that was touched but has no added line (a pure rename or copy, an
// added empty file, a type change) is present in Lines with an empty set, so
// a finding that names only the path counts as new while line findings on a
// renamed file stay rename-aware.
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
	var prefix string
	if opt.Head == "" {
		top, p, err := r.topLevel(ctx)
		if err != nil {
			return nil, fmt.Errorf("newcode: worktree: %w", err)
		}
		r.dir, prefix = top, p
	}

	headRef := opt.Head
	if headRef == "" {
		headRef = "HEAD"
	}
	headSHA, err := r.resolve(ctx, headRef)
	if err != nil {
		return nil, err
	}
	baseSHA, err := r.resolve(ctx, opt.Base)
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

	sides := []string{baseSHA, headSHA, "--"}

	patch, err := r.run(ctx, diffArgs(headSHA, diffFlags, sides...)...)
	if err != nil {
		return nil, fmt.Errorf("newcode: diff: %w", err)
	}
	if len(patch) > 0 && patch[len(patch)-1] != '\n' {
		return nil, errors.New("newcode: diff: truncated patch: missing final newline")
	}
	lines, records, err := parsePatch(bytes.NewReader(patch))
	if err != nil {
		return nil, err
	}

	ns, err := r.run(ctx, diffArgs(headSHA, nameStatusFlags, sides...)...)
	if err != nil {
		return nil, fmt.Errorf("newcode: diff --name-status: %w", err)
	}
	status, err := parseNameStatus(ns)
	if err != nil {
		return nil, err
	}
	if err := checkRecords(records, status.records); err != nil {
		return nil, err
	}
	if err := r.checkCounts(ctx, records, baseSHA, headSHA); err != nil {
		return nil, err
	}
	for _, p := range status.touched {
		if _, ok := lines[p]; !ok {
			lines[p] = map[int]struct{}{}
		}
	}

	result := &Result{Lines: lines, Prefix: prefix, BaseSHA: baseSHA, HeadSHA: headSHA,
		Deleted: status.deleted, Renames: status.renames}
	if opt.Head == "" {
		if err := r.compareWorktree(ctx, result); err != nil {
			return nil, fmt.Errorf("newcode: worktree: %w", err)
		}
	}
	return result, nil
}

// topLevel returns the top level of the working tree and the prefix of r.dir
// within it, with a trailing slash. Compute runs every later command from the
// top level, so neither the current directory nor diff.relative can change
// which paths git reports. The top level joined with the prefix must be r.dir
// itself; otherwise (core.worktree pointing elsewhere, for example) git
// would describe another tree than the one that was scanned.
func (r runner) topLevel(ctx context.Context) (string, string, error) {
	out, err := r.run(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", "", err
	}
	top := strings.TrimSuffix(string(out), "\n")
	out, err = r.run(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return "", "", err
	}
	prefix := strings.TrimSuffix(string(out), "\n")
	if !filepath.IsAbs(filepath.FromSlash(top)) {
		return "", "", fmt.Errorf("git reported top level %q", top)
	}
	if prefix != "" && (!strings.HasSuffix(prefix, "/") || checkPath(strings.TrimSuffix(prefix, "/")) != nil) {
		return "", "", fmt.Errorf("git reported prefix %q", prefix)
	}
	want, err := os.Stat(r.dir)
	if err != nil {
		return "", "", err
	}
	got, err := os.Stat(filepath.Join(top, filepath.FromSlash(prefix)))
	if err != nil || !os.SameFile(want, got) {
		return "", "", fmt.Errorf("git top level %q and prefix %q do not name the scan directory", top, prefix)
	}
	return top, prefix, nil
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

// checkRecords compares the file records of the patch with the name-status
// entries, in both directions. Every record must be complete, every entry must
// have exactly the records git writes for it and no record may be left over.
// Any difference means some output cannot be accounted for, so no line set
// derived from it can be trusted.
func checkRecords(records []*patchRecord, entries []fileChange) error {
	seen := make(map[fileChange]int, len(records))
	for _, r := range records {
		c, err := r.change()
		if err != nil {
			return fmt.Errorf("newcode: patch record at line %d: %w", r.line, err)
		}
		seen[c]++
	}
	for _, e := range entries {
		if seen[e] == 0 {
			return fmt.Errorf("newcode: name-status lists %c %q, for which the patch has no %c record", e.kind, e.newPath, e.kind)
		}
		seen[e]--
	}
	for c, n := range seen {
		if n > 0 {
			return fmt.Errorf("newcode: patch has a %c record for %q that name-status does not list", c.kind, c.newPath)
		}
	}
	return nil
}

// nameStatus is the parsed output of `git diff --name-status -M -z`.
type nameStatus struct {
	deleted []string          // sorted
	renames map[string]string // old path -> new path
	touched []string          // new-side paths added, modified, renamed, copied or changed in type; sorted
	records []fileChange      // the patch records git writes for these entries
}

// parseNameStatus parses `git diff --name-status -M -z` output. Only the
// statuses A, M, T, D, R<score> and C<score> are supported, and every field
// must be NUL-terminated; anything else is an error.
func parseNameStatus(b []byte) (nameStatus, error) {
	ns := nameStatus{renames: map[string]string{}}
	if len(b) == 0 {
		return ns, nil
	}
	if b[len(b)-1] != 0 {
		return nameStatus{}, errors.New("newcode: truncated name-status output: missing final terminator")
	}
	toks := strings.Split(string(b[:len(b)-1]), "\x00")
	for i := 0; i < len(toks); {
		st := toks[i]
		i++
		paths := 1
		switch {
		case st == "A" || st == "M" || st == "T" || st == "D":
		case validScoredStatus(st):
			paths = 2
		default:
			return nameStatus{}, fmt.Errorf("newcode: unsupported name-status status %q", trunc(st))
		}
		if len(toks)-i < paths {
			return nameStatus{}, errors.New("newcode: truncated name-status output")
		}
		for _, p := range toks[i : i+paths] {
			if err := checkPath(p); err != nil {
				return nameStatus{}, fmt.Errorf("newcode: name-status: %w", err)
			}
		}
		oldP, newP := toks[i], toks[i+paths-1]
		i += paths
		add := func(k recordKind) {
			ns.records = append(ns.records, fileChange{k, oldP, newP})
		}
		switch st[0] {
		case 'D':
			ns.deleted = append(ns.deleted, newP)
			add(kindDelete)
			continue
		case 'A':
			add(kindAdd)
		case 'M':
			add(kindModify)
		case 'T': // git writes a type change as a deletion and an addition
			add(kindDelete)
			add(kindAdd)
		case 'R':
			ns.renames[oldP] = newP
			add(kindRename)
		case 'C':
			add(kindCopy)
		}
		ns.touched = append(ns.touched, newP)
	}
	sort.Strings(ns.deleted)
	sort.Strings(ns.touched)
	return ns, nil
}

// validScoredStatus reports whether st is a rename or copy status as git
// writes it: R or C followed by a three-digit score of at most 100.
func validScoredStatus(st string) bool {
	if len(st) != 4 || (st[0] != 'R' && st[0] != 'C') {
		return false
	}
	for i := 1; i < 4; i++ {
		if st[i] < '0' || st[i] > '9' {
			return false
		}
	}
	return st[1:] <= "100"
}

// compareWorktree checks every regular HEAD blob, since a checkout conversion
// can change the bytes of a path that has no committed changes. No Git
// worktree diff is needed, so the tree cannot select a clean filter here.
// r.dir must be the top level. Any path whose bytes cannot be shown to equal
// the HEAD blob, including a path that is missing or unreadable, becomes
// whole-file new: no committed-diff line is ever dropped here.
func (r runner) compareWorktree(ctx context.Context, result *Result) error {
	root, err := os.OpenRoot(r.dir)
	if err != nil {
		return err
	}
	defer root.Close()

	known, err := r.run(ctx, "ls-files", "-z", "--cached", "--others")
	if err != nil {
		return err
	}
	result.KnownPaths = make(map[string]struct{})
	checkoutPaths := make(map[string]struct{})
	for _, p := range strings.Split(string(known), "\x00") {
		if p == "" || strings.HasSuffix(p, "/") {
			continue
		}
		checkoutPaths[p] = struct{}{}
		if relative, ok := strings.CutPrefix(p, result.Prefix); ok {
			result.KnownPaths[relative] = struct{}{}
		}
	}

	staged, err := r.run(ctx, "diff", "--cached", "--name-only", "-z", "--no-renames",
		"--no-relative", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", result.HeadSHA, "--")
	if err != nil {
		return err
	}
	for _, p := range strings.Split(string(staged), "\x00") {
		if p != "" {
			result.Lines[p] = nil
		}
	}

	tree, err := r.run(ctx, "ls-tree", "-r", "-z", "--full-tree", result.HeadSHA)
	if err != nil {
		return err
	}
	deleted := make(map[string]struct{})
	for _, p := range result.Deleted {
		deleted[p] = struct{}{}
	}
	for _, entry := range strings.Split(string(tree), "\x00") {
		if entry == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		meta, p, ok := strings.Cut(entry, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 || checkPath(p) != nil {
			return errors.New("malformed ls-tree output")
		}
		delete(checkoutPaths, p)
		if fields[0] != "100644" && fields[0] != "100755" {
			// A regular file replacing a symlink or submodule has no usable line map.
			result.Lines[p] = nil
			continue
		}
		name, err := filepath.Localize(p)
		if err != nil {
			result.Lines[p] = nil
			continue
		}
		info, err := root.Lstat(name)
		if err != nil {
			// Missing or unreadable now, but the scan may have seen it: keep
			// every line rather than drop the committed diff.
			if errors.Is(err, os.ErrNotExist) {
				deleted[p] = struct{}{}
			}
			result.Lines[p] = nil
			continue
		}
		if !info.Mode().IsRegular() || !matchesBlob(root, name, info, fields[2]) {
			result.Lines[p] = nil
		}
	}
	for p := range checkoutPaths {
		result.Lines[p] = nil
	}
	result.Deleted = result.Deleted[:0]
	for p := range deleted {
		result.Deleted = append(result.Deleted, p)
	}
	sort.Strings(result.Deleted)
	return nil
}

// matchesBlob reports whether the regular file name, described by info from
// Lstat, still is that file and has exactly the content of blob oid. The open
// handle is checked against info, so a path swapped for a symlink or another
// file after the Lstat does not match.
func matchesBlob(root *os.Root, name string, info os.FileInfo, oid string) bool {
	var digest hash.Hash
	switch len(oid) {
	case sha1.Size * 2:
		digest = sha1.New()
	case sha256.Size * 2:
		digest = sha256.New()
	default:
		return false
	}
	file, err := root.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(info, st) || st.Size() != info.Size() {
		return false
	}
	size := info.Size()
	fmt.Fprintf(digest, "blob %d\x00", size)
	n, err := io.Copy(digest, io.LimitReader(file, size+1))
	return err == nil && n == size && hex.EncodeToString(digest.Sum(nil)) == oid
}
