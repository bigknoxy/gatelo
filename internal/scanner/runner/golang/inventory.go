// Package golang holds what the staticcheck and gosec adapters share: the
// Go file inventory, the module-layout checks and load-error detection.
// Both engines load packages through go/packages, so they fail in the same ways.
package golang

import (
	"fmt"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gatelo/internal/scanner/runner"
)

// Skip reasons.
const (
	reasonExtension   = "extension"
	reasonIgnoredDir  = "go-ignored-dir"
	reasonConstraints = "build-constraints"
	reasonCgo         = "cgo"
	reasonExcludedMod = "excluded-nested-module"
)

// Inventory is the tree's Go files as the engines will see them.
type Inventory struct {
	Analysed []string             `json:"analysed"`
	Skipped  []runner.SkippedFile `json:"skipped"`
}

// ignoredDir reports whether the go tool skips a directory of this name when
// it expands "./...": testdata, and names starting with "_" or ".".
func ignoredDir(name string) bool {
	return name == "testdata" || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".")
}

// hostContext matches how the engines run: the host platform with cgo off.
func hostContext() build.Context {
	ctxt := build.Default
	ctxt.GOOS = runtime.GOOS
	ctxt.GOARCH = runtime.GOARCH
	ctxt.CgoEnabled = false
	return ctxt
}

// Scan walks root without following symlinks and classifies every Go file.
//
// vendor directories are not counted at all: they are third-party code the
// engines do not report on. A symlink to a directory, or one named go.mod,
// go.sum, staticcheck.conf or *.go in any case, is an error, because the engines
// read through it and the target may lie outside root.
//
// Go files under a directory in skipMods (excluded nested modules) are
// recorded as skipped, not analysed.
func Scan(root string, skipMods []string) (Inventory, error) {
	var inv Inventory
	ctxt := hostContext()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == "vendor" {
				if err := checkVendorSymlinks(root, p); err != nil {
					return err
				}
				return filepath.SkipDir
			}
			return nil
		}
		if rel == "vendor" && d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("symlink in vendor unsupported: %s", rel)
		}
		ext := path.Ext(d.Name())
		if d.Type()&fs.ModeSymlink != 0 {
			return scanSymlink(p, rel)
		}
		if !d.Type().IsRegular() || !strings.EqualFold(ext, ".go") {
			return nil
		}
		if underAny(skipMods, rel) {
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExcludedMod})
			return nil
		}
		if ext != ".go" {
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExtension})
			return nil
		}
		reason, err := classify(&ctxt, p, rel)
		if err != nil {
			return err
		}
		if reason != "" {
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reason})
			return nil
		}
		inv.Analysed = append(inv.Analysed, rel)
		return nil
	})
	return inv, err
}

// checkVendorSymlinks rejects links without analysing any files in vendor.
// WalkDir uses Lstat semantics and never follows a symlinked directory.
func checkVendorSymlinks(root, vendor string) error {
	return filepath.WalkDir(vendor, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == vendor || d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		return fmt.Errorf("symlink in vendor unsupported: %s", filepath.ToSlash(rel))
	})
}

// symlinkInputKind names what an engine reads from a file with this base name,
// or "" when the name is not one an engine consumes. Names compare without
// case, because the file system may.
func symlinkInputKind(name string) string {
	switch strings.ToLower(name) {
	case "go.mod", "go.sum", "staticcheck.conf":
		return strings.ToLower(name)
	}
	if strings.EqualFold(path.Ext(name), ".go") {
		return "Go file"
	}
	return ""
}

// scanSymlink handles a symlink found by Scan. The Go tool and the engines read
// go.mod, go.sum, staticcheck.conf and Go files through a link, and a directory
// link hides every file below it from the inventory, so each of these fails the
// run. Any other link, or a dangling one, hides no Go input.
func scanSymlink(p, rel string) error {
	if kind := symlinkInputKind(path.Base(rel)); kind != "" {
		return fmt.Errorf("%s is a symlinked %s: it is read through the link and may point outside the tree", rel, kind)
	}
	if fi, err := os.Stat(p); err == nil && fi.IsDir() {
		return fmt.Errorf("symlinked directory unsupported: %s", rel)
	}
	return nil
}

// classify returns the reason the engines will not analyse the .go file, or "".
func classify(ctxt *build.Context, p, rel string) (string, error) {
	dirs := strings.Split(rel, "/")
	for _, d := range dirs[:len(dirs)-1] {
		if ignoredDir(d) {
			return reasonIgnoredDir, nil
		}
	}
	ok, err := ctxt.MatchFile(filepath.Dir(p), filepath.Base(p))
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", rel, err)
	}
	if !ok {
		return reasonConstraints, nil
	}
	// With CGO_ENABLED=0 the go tool drops a file importing "C" without a word.
	// A file whose header does not parse is left to the engine to report.
	f, _ := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
	if f != nil {
		for _, imp := range f.Imports {
			if s, uerr := strconv.Unquote(imp.Path.Value); uerr == nil && s == "C" {
				return reasonCgo, nil
			}
		}
	}
	return "", nil
}

// Applies reports whether the tree has a Go file or a case look-alike such as
// "A.GO". Symlinks are not followed and count for nothing.
func Applies(root string) (bool, string, error) {
	found := false
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() && strings.EqualFold(path.Ext(d.Name()), ".go") {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return false, "", err
	}
	if !found {
		return false, "no Go files (.go)", nil
	}
	return true, "", nil
}
