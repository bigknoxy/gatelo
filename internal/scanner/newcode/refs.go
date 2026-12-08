package newcode

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// Ref resolution. Git runs on a private repository without refs, so names are
// resolved here from the checkout's ref files. Only full object IDs, HEAD and
// ref names are accepted; no other revision syntax.

const (
	maxRefFile    = 1 << 10
	maxPackedRefs = 64 << 20
	maxSymrefs    = 5
)

var errNotAName = errors.New("pass a full commit ID or a branch, tag or remote-tracking name")

type refStore struct {
	repo         repository
	hexLen       int // length of an object ID; 0 until HEAD is resolved
	packed       map[string]string
	ambiguous    map[string]bool // fold keys of packed names; true if several share one
	packedHexLen int
	loaded       bool
}

// isHex reports whether s is an object ID of n digits, or of either format if n
// is 0.
func isHex(s string, n int) bool {
	if n == 0 && len(s) != len(emptyTreeSHA1) && len(s) != len(emptyTreeSHA256) || n != 0 && len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// checkRefName rejects every name that must not reach the file system,
// revision syntax included.
func checkRefName(name string) error {
	bad := func() error { return fmt.Errorf("%q is not a ref name", trunc(name)) }
	if name == "@" || strings.Contains(name, "..") || strings.Contains(name, "@{") || strings.ContainsAny(name, "\\^~:?*[ ") {
		return bad()
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return bad()
		}
	}
	for _, c := range strings.Split(name, "/") {
		if c == "" || strings.HasPrefix(c, ".") || strings.HasSuffix(c, ".lock") || strings.HasSuffix(c, ".") {
			return bad()
		}
	}
	return nil
}

// isRootRef reports whether name may live directly in the git directory, as
// HEAD and ORIG_HEAD do. Other files there, "config" for one, are not refs.
func isRootRef(name string) bool {
	if name != "HEAD" && !strings.HasSuffix(name, "_HEAD") {
		return false
	}
	return strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_-") == ""
}

// resolve returns the object ID that name stands for. It need not be a commit.
func (s *refStore) resolve(name string) (string, error) {
	if s.hexLen != 0 && isHex(name, s.hexLen) {
		return strings.ToLower(name), nil
	}
	if err := checkRefName(name); err != nil {
		return "", fmt.Errorf("%w; %w", err, errNotAName)
	}
	if name == "HEAD" {
		id, found, err := s.follow(name)
		if err != nil {
			return "", err
		}
		if !found {
			return "", errors.New("missing HEAD file")
		}
		return id, nil
	}
	var candidates []string
	if isRootRef(name) || strings.HasPrefix(name, "refs/") {
		candidates = append(candidates, name)
	}
	candidates = append(candidates, "refs/"+name, "refs/tags/"+name, "refs/heads/"+name,
		"refs/remotes/"+name, "refs/remotes/"+name+"/HEAD")
	for _, full := range candidates {
		id, found, err := s.follow(full)
		if err != nil {
			return "", err
		}
		if found {
			return id, nil
		}
	}
	return "", fmt.Errorf("no such ref; %w", errNotAName)
}

// follow reads the ref full, following symbolic refs.
func (s *refStore) follow(full string) (string, bool, error) {
	name := full
	for depth := 0; ; depth++ {
		id, target, found, err := s.read(name)
		switch {
		case err != nil:
			return "", false, fmt.Errorf("ref %q: %w", name, err)
		case !found && depth > 0:
			return "", false, fmt.Errorf("symbolic ref %q points to %q, which does not exist", full, name)
		case !found:
			return "", false, nil
		case target == "":
			return id, true, nil
		case depth == maxSymrefs:
			return "", false, fmt.Errorf("symbolic ref %q is nested more than %d deep", full, maxSymrefs)
		}
		if err := checkRefName(target); err != nil || !strings.HasPrefix(target, "refs/") {
			return "", false, fmt.Errorf("symbolic ref %q has a bad target %q", name, trunc(target))
		}
		name = target
	}
}

// read returns the object ID or symbolic target of the ref name, from its
// loose file or else from packed-refs.
func (s *refStore) read(name string) (id, target string, found bool, err error) {
	perWorktree := !strings.HasPrefix(name, "refs/") || strings.HasPrefix(name, "refs/bisect/") ||
		strings.HasPrefix(name, "refs/worktree/") || strings.HasPrefix(name, "refs/rewritten/")
	dir := s.repo.commonDir
	if perWorktree {
		dir = s.repo.gitDir
	}
	var data []byte
	if name == "HEAD" {
		data, err = readMetadataPath(filepath.Join(dir, name), maxRefFile, true)
		if errors.Is(err, fs.ErrNotExist) {
			return "", "", false, nil
		}
		found = err == nil
	} else {
		if err := checkLooseRefNotLink(dir, name); err != nil {
			return "", "", false, err
		}
		data, found, err = readRegular(dir, name, maxRefFile)
	}
	if err != nil {
		return "", "", false, err
	}
	if found {
		if err := checkLooseRefSpelling(dir, name); err != nil {
			return "", "", false, err
		}
		line, ok := strings.CutSuffix(string(data), "\n")
		if ok || name == "HEAD" {
			if t, symbolic := strings.CutPrefix(line, "ref: "); symbolic && t != "" {
				return "", t, true, nil
			}
			if isHex(line, s.hexLen) {
				return strings.ToLower(line), "", true, nil
			}
		}
		return "", "", false, errors.New("malformed ref file")
	}
	if perWorktree {
		return "", "", false, nil
	}
	id, found, err = s.readPacked(name)
	return id, "", found, err
}

// checkLooseRefNotLink rejects a loose ref that is a symbolic link. Followed,
// it can reach a file git would not read; dangling, it looks absent and the
// packed value, which git does not use then, would take its place.
func checkLooseRefNotLink(dir, name string) error {
	root, err := openMetadataRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	local, err := filepath.Localize(name)
	if err != nil {
		return fmt.Errorf("unusable file name %q: %w", name, err)
	}
	info, err := root.Lstat(local)
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		return nil
	case err != nil:
		return err
	case info.Mode()&fs.ModeSymlink != 0:
		return errors.New("the ref file is a symbolic link, which is not supported; pass a full commit ID")
	}
	return nil
}

func checkLooseRefSpelling(dir, name string) error {
	for _, component := range strings.Split(name, "/") {
		listed, err := listedName(dir, component, false, maxDirectoryEntries)
		if err != nil {
			return err
		}
		if listed != component {
			return fmt.Errorf("ref name %q differs only by case from an existing ref; pass a full commit ID", trunc(name))
		}
		dir = filepath.Join(dir, component)
	}
	return nil
}

// foldRefName maps each rune to the lowest rune in its Unicode simple
// case-fold cycle, so the keys of valid UTF-8 names have the same equivalence
// as strings.EqualFold. Other names are their own key: folding would turn every
// invalid byte into U+FFFD and make unrelated names equal.
func foldRefName(name string) string {
	if !utf8.ValidString(name) {
		return name
	}
	var key strings.Builder
	for _, r := range name {
		lowest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			lowest = min(lowest, next)
		}
		key.WriteRune(lowest)
	}
	return key.String()
}

func (s *refStore) readPacked(name string) (string, bool, error) {
	if err := s.loadPacked(); err != nil {
		return "", false, err
	}
	// Only a name that is itself in question fails: other refs that differ
	// by case, common among remote branches, do not affect it.
	if s.ambiguous[foldRefName(name)] {
		return "", false, errors.New("packed-refs holds names that differ only by case from this one; pass a full commit ID")
	}
	id, found := s.packed[name]
	return id, found, nil
}

func (s *refStore) loadPacked() error {
	if !s.loaded {
		data, found, err := readRegular(s.repo.commonDir, "packed-refs", maxPackedRefs)
		if err != nil {
			return fmt.Errorf("packed-refs: %w", err)
		}
		if !found {
			s.loaded = true
			return nil
		}
		packed := make(map[string]string)
		ambiguous := make(map[string]bool)
		hexLen := s.hexLen
		canPeel := false
		for len(data) > 0 {
			raw, after, ok := bytes.Cut(data, []byte("\n"))
			if !ok {
				return errors.New("malformed packed-refs: missing final newline")
			}
			data = after
			line := string(raw)
			switch {
			case strings.HasPrefix(line, "#"):
				canPeel = false
			case strings.HasPrefix(line, "^"):
				if !canPeel || !isHex(line[1:], hexLen) {
					return errors.New("malformed packed-refs peeled line")
				}
				canPeel = false
			default:
				id, ref, ok := strings.Cut(line, " ")
				if !ok || !isHex(id, hexLen) || !strings.HasPrefix(ref, "refs/") || checkRefName(ref) != nil {
					return errors.New("malformed packed-refs line")
				}
				if _, exists := packed[ref]; exists {
					return fmt.Errorf("duplicate packed-refs name %q", trunc(ref))
				}
				key := foldRefName(ref)
				_, seen := ambiguous[key]
				ambiguous[key] = seen
				packed[ref] = strings.ToLower(id)
				hexLen = len(id)
				canPeel = true
			}
		}
		if len(packed) != 0 {
			s.packedHexLen = hexLen
		}
		s.packed, s.ambiguous, s.loaded = packed, ambiguous, true
	}
	// A symbolic HEAD may have been resolved through packed-refs before
	// the repository's object ID width was known.
	if s.hexLen != 0 && s.packedHexLen != 0 && s.packedHexLen != s.hexLen {
		return errors.New("malformed packed-refs: wrong object ID length")
	}
	return nil
}
