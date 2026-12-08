package newcode

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- needed to match git SHA-1 object IDs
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
	"time"

	"gatelo/internal/scanner/model"
)

const (
	maxStderr             = 2048
	maxRevisionOutput     = 4 << 10
	maxListingOutput      = 64 << 20
	defaultComputeTimeout = 2 * time.Minute
	gitWaitDelay          = time.Second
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
// subcommand. git reads no configuration but that of the private repository
// (see isolate.go), so these are a second layer: command-line -c has the highest
// precedence of any configuration source, and each entry below overrides any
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
//	                           rest (also --no-relative, and the index commands
//	                           run from the top level).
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

type runner struct {
	git  string
	dir  string // working directory of git
	repo string // the private git directory
	env  []string
}

// run executes git on the private repository with the hardening options and
// the environment of gitEnv, and returns stdout.
var errGitOutputLimit = errors.New("output limit exceeded")

func (r runner) run(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{"--git-dir=" + r.repo}, hardening...)
	full = append(full, args...)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(runCtx, r.git, full...)
	name := subcommand(args)
	limit := maxListingOutput
	if name == "rev-parse" || name == "merge-base" {
		limit = maxRevisionOutput
	}
	cmd.Dir = r.dir
	cmd.WaitDelay = gitWaitDelay
	cmd.Env = r.env
	stdout := &capWriter{max: limit, onLimit: cancel}
	stderr := &capWriter{max: maxStderr + 1}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.exceeded {
		return nil, fmt.Errorf("git %s: %w (%d bytes)", name, errGitOutputLimit, limit)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr.buf.String())
		if len(msg) > maxStderr {
			msg = msg[:maxStderr] + "..."
		}
		if msg != "" {
			return nil, fmt.Errorf("git %s: %w: %s", name, err, msg)
		}
		return nil, fmt.Errorf("git %s: %w", name, err)
	}
	return stdout.buf.Bytes(), nil
}

// index returns r set up for the commands that read the checkout's index and
// working tree.
func (r runner) index(repo repository, path string) runner {
	r.dir = repo.root
	r.env = append(append([]string{}, r.env...),
		"GIT_INDEX_FILE="+path,
		"GIT_WORK_TREE="+repo.root)
	return r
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
	buf      bytes.Buffer
	max      int
	onLimit  func()
	exceeded bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.max - w.buf.Len()
	if len(p) > room && w.onLimit != nil {
		w.exceeded = true
		w.onLimit()
		return 0, errGitOutputLimit
	}
	if room > 0 {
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

func resolveError(ref string, err error) error {
	return fmt.Errorf("newcode: cannot resolve %q: %w", ref, err)
}

// commit resolves id, the object ID that ref stands for, to a commit.
func (r runner) commit(ctx context.Context, ref, id string) (string, error) {
	out, err := r.run(ctx, "rev-parse", "--verify", "--end-of-options", id+"^{commit}")
	if err != nil {
		return "", resolveError(ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Compute returns the lines added or changed relative to the base.
//
// A path that was touched but has no added line (a pure rename or copy, an
// added empty file, a type change) is present in Lines with an empty set, so
// a finding that names only the path counts as new while line findings on a
// renamed file stay rename-aware.
//
// Base and Head are a full object ID, HEAD or a ref name. No git process reads
// the checkout's configuration; see isolate.go, also for what remains exposed.
func Compute(ctx context.Context, opt Options) (res *Result, err error) {
	ctx, cancel := computeContext(ctx)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			res, err = nil, ctx.Err()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opt.Dir == "" {
		return nil, errors.New("newcode: Dir is required")
	}
	if err := validRef("Base", opt.Base, true); err != nil {
		return nil, err
	}
	if err := validRef("Head", opt.Head, false); err != nil {
		return nil, err
	}
	fail := func(err error) error {
		if opt.Head == "" {
			return fmt.Errorf("newcode: worktree: %w", err)
		}
		return fmt.Errorf("newcode: %w", err)
	}
	repo, err := discover(opt.Dir)
	if err != nil {
		return nil, fail(err)
	}
	git, err := resolveGit(opt.GitPath, repo.root)
	if err != nil {
		return nil, fail(err)
	}
	if st, err := os.Stat(filepath.Join(repo.commonDir, "reftable")); err == nil && st.IsDir() {
		return nil, fail(fmt.Errorf("the repository uses the reftable ref backend, which is not supported; %w from a repository with ref files", errNotAName))
	}
	// HEAD comes first: the length of its ID is the object format.
	refs := &refStore{repo: repo}
	headID, err := refs.resolve("HEAD")
	if err != nil {
		return nil, resolveError("HEAD", err)
	}
	refs.hexLen = len(headID)
	if err := refs.loadPacked(); err != nil {
		return nil, fail(err)
	}
	headRef := opt.Head
	if headRef == "" {
		headRef = "HEAD"
	} else if headID, err = refs.resolve(headRef); err != nil {
		return nil, resolveError(headRef, err)
	}
	baseID, err := refs.resolve(opt.Base)
	if err != nil {
		return nil, resolveError(opt.Base, err)
	}
	shallow, err := readShallow(repo.commonDir, refs.hexLen)
	if err != nil {
		return nil, fail(err)
	}

	private, err := newPrivateRepo(refs.hexLen, shallow, repo.root, repo.gitDir, repo.commonDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cleanupErr := private.remove(); cleanupErr != nil && err == nil {
			res = nil
			err = fmt.Errorf("newcode: remove private git directory: %w", cleanupErr)
		}
	}()
	r := runner{git: git, dir: private.base, repo: private.gitDir(), env: gitEnv(private, repo.objects)}

	headSHA, err := r.commit(ctx, headRef, headID)
	if err != nil {
		return nil, err
	}
	baseSHA, err := r.commit(ctx, opt.Base, baseID)
	if err != nil {
		return nil, err
	}
	if !opt.NoMergeBase {
		mb, err := r.mergeBase(ctx, baseSHA, headSHA, len(shallow) > 0)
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

	result := &Result{Lines: lines, BaseSHA: baseSHA, HeadSHA: headSHA,
		Deleted: status.deleted, Renames: status.renames}
	if opt.Head == "" {
		result.Prefix = repo.prefix
		if err := r.compareWorktree(ctx, repo, result); err != nil {
			return nil, fmt.Errorf("newcode: worktree: %w", err)
		}
	}
	return result, nil
}

func (r runner) mergeBase(ctx context.Context, a, b string, shallow bool) (string, error) {
	out, err := r.run(ctx, "merge-base", a, b)
	if err == nil {
		if sha := strings.TrimSpace(string(out)); sha != "" {
			return sha, nil
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if errors.Is(err, errGitOutputLimit) {
		return "", err
	}
	if shallow {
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
// Any path whose bytes cannot be shown to equal
// the HEAD blob, including a path that is missing or unreadable, becomes
// whole-file new: no committed-diff line is ever dropped here.
func (r runner) compareWorktree(ctx context.Context, repo repository, result *Result) error {
	data, err := loadIndex(filepath.Join(repo.gitDir, "index"), len(result.HeadSHA))
	if err != nil {
		return err
	}
	path := filepath.Join(r.repo, "index")
	if data != nil {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
	}
	// The private configuration is the only one, so no diff.orderFile or
	// exclude setting applies; without --exclude options ls-files reads no
	// exclude file, per directory or in info/.
	index := r.index(repo, path)
	root, err := openMetadataRoot(repo.root)
	if err != nil {
		return err
	}
	defer root.Close()

	known, err := index.run(ctx, "ls-files", "-z", "--cached", "--others")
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

	staged, err := index.run(ctx, "diff", "--cached", "--name-only", "-z", "--no-renames",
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
		if !info.Mode().IsRegular() || !matchesBlob(ctx, root, name, info, fields[2]) {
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
func matchesBlob(ctx context.Context, root *os.Root, name string, info os.FileInfo, oid string) bool {
	var digest hash.Hash
	switch len(oid) {
	case sha1.Size * 2:
		digest = sha1.New() // #nosec G401 -- git object IDs in SHA-1 repositories, not a security hash
	case sha256.Size * 2:
		digest = sha256.New()
	default:
		return false
	}
	file, err := openMetadata(root, name)
	if err != nil {
		return false
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(info, st) || st.Size() != info.Size() {
		return false
	}
	size := st.Size()
	fmt.Fprintf(digest, "blob %d\x00", size)
	n, err := io.Copy(digest, io.LimitReader(contextReader{ctx, file}, size+1))
	return err == nil && n == size && hex.EncodeToString(digest.Sum(nil)) == oid
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func computeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultComputeTimeout)
}

func resolveGit(path, checkout string) (string, error) {
	if path == "" {
		path = "git"
	}
	// Make explicit relative paths absolute before LookPath so it does
	// not search PATH when the caller supplies a path with a separator.
	if filepath.Base(path) != path {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("git path: %w", err)
		}
		path = abs
	}
	found, err := exec.LookPath(path)
	if err != nil {
		return "", fmt.Errorf("git path: %w", err)
	}
	abs, err := filepath.Abs(found)
	if err != nil {
		return "", fmt.Errorf("git path: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("git path: %w", err)
	}
	for _, candidate := range []string{abs, real} {
		inside, err := within(checkout, candidate)
		if err != nil {
			return "", fmt.Errorf("git path: %w", err)
		}
		if inside {
			return "", fmt.Errorf("git executable %q lies inside the scanned checkout", candidate)
		}
	}
	if err := checkGitExecutable(real); err != nil {
		return "", err
	}
	return real, nil
}
