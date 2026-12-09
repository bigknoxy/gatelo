package execcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrNotRegular marks an evidence path that is a symlink or another special file.
var ErrNotRegular = errors.New("not a regular file")

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReadEvidence reads an evidence file without following a symlink: the path
// must name a regular file, and the file opened must be that same file.
func ReadEvidence(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, fmt.Errorf("%s changed while being opened: %w", path, ErrNotRegular)
	}
	return io.ReadAll(f)
}

// CheckEvidenceDir fails unless dir is a real directory, not a symlink to one.
func CheckEvidenceDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a real directory (symlinks are refused)", dir)
	}
	return nil
}

// writeNew creates path, failing if anything (a symlink included) is there.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	return errors.Join(werr, f.Close())
}

// HashSources returns the SHA-256 of each root-relative file. Reads go through
// a root handle, so a symlink leading out of the repository is an error.
func HashSources(root string, rels []string) (map[string]string, error) {
	rt, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	out := make(map[string]string, len(rels))
	for _, rel := range rels {
		h, err := hashIn(rt, rel)
		if err != nil {
			return nil, fmt.Errorf("source %s: %w", rel, err)
		}
		out[rel] = h
	}
	return out, nil
}

func hashIn(rt *os.Root, rel string) (string, error) {
	name := filepath.FromSlash(rel)
	st, err := rt.Stat(name)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", ErrNotRegular
	}
	f, err := rt.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isConfigName(name string) bool {
	n := strings.ToLower(name)
	return n == ".editorconfig" || strings.HasSuffix(n, ".globalconfig") || strings.HasSuffix(n, ".ruleset")
}

// ConfigFiles lists the analyzer configuration files under root,
// root-relative, skipping build output and dependency directories.
func ConfigFiles(root string) ([]string, error) {
	return walk(root, isConfigName)
}

// Inventory lists the *.cs files under root, root-relative, skipping build
// output and dependency directories.
func Inventory(root string) ([]string, error) {
	return walk(root, func(name string) bool { return strings.EqualFold(filepath.Ext(name), ".cs") })
}

func walk(root string, want func(name string) bool) ([]string, error) {
	out := []string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !want(d.Name()) {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}

// inSkippedDir reports whether a root-relative path lies in build output.
func inSkippedDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if skipDirs[p] {
			return true
		}
	}
	return false
}

// InjectionDigest identifies the MSBuild files and analyzer configuration this
// gatelo build injects. Evidence made with different ones is not accepted.
func InjectionDigest() string {
	h := sha256.New()
	for _, name := range injectedFiles {
		data, err := msbuildFS.ReadFile(name)
		if err != nil {
			return "" // embedded at build time; an empty digest never verifies
		}
		fmt.Fprintf(h, "%s\x00%d\x00", name, len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))
}
