package newcode

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The patch text alone cannot show that it is complete: output cut at a hunk
// boundary still parses. The line counts of `git diff --numstat` are a second
// answer from git, and every file record of the patch must agree with them.

// numstatFlags are used for the numstat diff: diffFlags without --unified=0,
// which would add patch output.
var numstatFlags = append([]string{"--numstat", "-z"}, commonDiffFlags...)

// sideFlags are numstatFlags for counting the lines of one side of a type
// change. Submodules must not be ignored here: the patch writes the submodule
// side of a type change as a one-line record.
var sideFlags = append(append([]string{}, numstatFlags...), "--ignore-submodules=none")

// Object IDs of the empty tree, which git knows without it being stored.
const (
	emptyTreeSHA1   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	emptyTreeSHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
)

// emptyTree returns the empty tree ID in the object format of oid.
func emptyTree(oid string) string {
	if len(oid) == len(emptyTreeSHA256) {
		return emptyTreeSHA256
	}
	return emptyTreeSHA1
}

// diffArgs builds a diff command. --numstat ignores --text, so every diff
// reads attributes from the empty tree: no .gitattributes file of the analysed
// tree can then mark a file as binary (see also hardening and runner.run).
// All diffs use it, so that they classify files alike.
func diffArgs(oid string, flags []string, sides ...string) []string {
	args := []string{"--attr-source=" + emptyTree(oid), "--literal-pathspecs", "diff"}
	return append(append(args, flags...), sides...)
}

// lineCount is one numstat entry.
type lineCount struct {
	added, deleted int
	binary         bool   // "-" "-"
	oldPath        string // source of a rename or copy; otherwise the path itself
}

// parseNumstat parses `git diff --numstat -z` output into counts by new path.
// An entry is "added TAB deleted TAB path NUL", or for a rename or copy
// "added TAB deleted TAB NUL old NUL new NUL". A path is everything after the
// second tab, since -z writes tabs in names as they are.
func parseNumstat(b []byte) (map[string]lineCount, error) {
	out := map[string]lineCount{}
	if len(b) == 0 {
		return out, nil
	}
	if b[len(b)-1] != 0 {
		return nil, errors.New("newcode: truncated numstat output: missing final terminator")
	}
	toks := strings.Split(string(b[:len(b)-1]), "\x00")
	for i := 0; i < len(toks); {
		f := strings.SplitN(toks[i], "\t", 3)
		i++
		if len(f) != 3 {
			return nil, fmt.Errorf("newcode: malformed numstat entry %q", trunc(toks[i-1]))
		}
		var c lineCount
		if f[0] == "-" && f[1] == "-" {
			c.binary = true
		} else {
			var errA, errD error
			c.added, errA = parseNum(f[0])
			c.deleted, errD = parseNum(f[1])
			if err := errors.Join(errA, errD); err != nil {
				return nil, fmt.Errorf("newcode: malformed numstat counts: %w", err)
			}
		}
		path := f[2]
		c.oldPath = path
		if path == "" { // rename or copy
			if len(toks)-i < 2 {
				return nil, errors.New("newcode: truncated numstat rename entry")
			}
			c.oldPath, path = toks[i], toks[i+1]
			i += 2
		}
		for _, p := range []string{c.oldPath, path} {
			if err := checkPath(p); err != nil {
				return nil, fmt.Errorf("newcode: numstat: %w", err)
			}
		}
		if _, dup := out[path]; dup {
			return nil, fmt.Errorf("newcode: numstat lists %q twice", trunc(path))
		}
		out[path] = c
	}
	return out, nil
}

// patchCount is what the patch records of one new path add and remove: a
// single record, or the deletion and addition of a type change.
type patchCount struct {
	records []fileChange
	added   []int
	removed []int
}

func countRecords(records []*patchRecord) (map[string]*patchCount, error) {
	out := map[string]*patchCount{}
	for _, r := range records {
		c, err := r.change()
		if err != nil {
			return nil, fmt.Errorf("newcode: patch record at line %d: %w", r.line, err)
		}
		pc := out[c.newPath]
		if pc == nil {
			pc = &patchCount{}
			out[c.newPath] = pc
		} else if len(pc.records) != 1 || pc.records[0].kind != kindDelete || c.kind != kindAdd {
			return nil, fmt.Errorf("newcode: patch has a repeated record for %q", trunc(c.newPath))
		}
		pc.records = append(pc.records, c)
		pc.added = append(pc.added, r.added)
		pc.removed = append(pc.removed, r.removed)
	}
	return out, nil
}

// matchCounts compares the patch records with the numstat entries, in both
// directions, and returns the paths of type changes, sorted. numstat counts a
// type change as one comparison of the old content with the new, while the
// patch removes all of the old and adds all of the new, so here only the
// difference in length can be compared; checkTypeChanges compares each side.
func matchCounts(patch map[string]*patchCount, stat map[string]lineCount) ([]string, error) {
	var typed []string
	for _, p := range sortedKeys(stat) {
		if stat[p].binary {
			return nil, fmt.Errorf("newcode: numstat reports %q as binary although text is forced (check .git/info/attributes)", trunc(p))
		}
		if patch[p] == nil {
			return nil, fmt.Errorf("newcode: numstat lists %q, for which the patch has no record", trunc(p))
		}
	}
	for _, p := range sortedKeys(patch) {
		pc := patch[p]
		s, ok := stat[p]
		if !ok {
			return nil, fmt.Errorf("newcode: patch has a record for %q that numstat does not list", trunc(p))
		}
		if s.oldPath != pc.records[0].oldPath {
			return nil, fmt.Errorf("newcode: patch and numstat name different sources for %q", trunc(p))
		}
		if len(pc.records) == 2 {
			if pc.added[0] != 0 || pc.removed[1] != 0 || pc.added[1]-pc.removed[0] != s.added-s.deleted {
				return nil, countError(p, pc.added[1], pc.removed[0], s)
			}
			typed = append(typed, p)
			continue
		}
		if pc.added[0] != s.added || pc.removed[0] != s.deleted {
			return nil, countError(p, pc.added[0], pc.removed[0], s)
		}
	}
	return typed, nil
}

func countError(path string, added, removed int, s lineCount) error {
	return fmt.Errorf("newcode: incomplete patch for %q: it adds %d and removes %d line(s), numstat says %d and %d",
		trunc(path), added, removed, s.added, s.deleted)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// checkCounts fails unless the patch records agree with git's line counts.
func (r runner) checkCounts(ctx context.Context, records []*patchRecord, baseSHA, headSHA string) error {
	patch, err := countRecords(records)
	if err != nil {
		return err
	}
	stat, err := r.numstat(ctx, diffArgs(headSHA, numstatFlags, baseSHA, headSHA, "--"))
	if err != nil {
		return err
	}
	typed, err := matchCounts(patch, stat)
	if err != nil {
		return err
	}
	for len(typed) > 0 {
		// Bounded batches keep the command line short.
		n, size := 0, 0
		for n < len(typed) && (n == 0 || size+len(typed[n]) < pathBatch) {
			size += len(typed[n]) + 1
			n++
		}
		if err := r.checkTypeChanges(ctx, patch, typed[:n], baseSHA, headSHA); err != nil {
			return err
		}
		typed = typed[n:]
	}
	return nil
}

const pathBatch = 8 << 10

// checkTypeChanges compares each side of the type changes of paths with the
// length of that side, counted as an addition to the empty tree.
func (r runner) checkTypeChanges(ctx context.Context, patch map[string]*patchCount, paths []string, baseSHA, headSHA string) error {
	for side, sha := range []string{baseSHA, headSHA} {
		sides := append([]string{emptyTree(headSHA), sha, "--"}, paths...)
		stat, err := r.numstat(ctx, diffArgs(headSHA, sideFlags, sides...))
		if err != nil {
			return err
		}
		if len(stat) != len(paths) {
			return fmt.Errorf("newcode: numstat lists %d of %d type-changed paths from %q on", len(stat), len(paths), trunc(paths[0]))
		}
		for _, p := range paths {
			s, ok := stat[p]
			got := patch[p].removed[0]
			if side == 1 {
				got = patch[p].added[1]
			}
			if !ok || s.binary || s.deleted != 0 || s.added != got {
				return fmt.Errorf("newcode: incomplete patch for %q: a side of its type change has %d line(s), numstat disagrees", trunc(p), got)
			}
		}
	}
	return nil
}

func (r runner) numstat(ctx context.Context, args []string) (map[string]lineCount, error) {
	out, err := r.run(ctx, args...)
	if err != nil {
		return nil, fmt.Errorf("newcode: diff --numstat: %w", err)
	}
	return parseNumstat(out)
}
