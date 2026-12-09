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
	reasonSymlink     = "symlink"
	reasonIgnoredDir  = "go-ignored-dir"
	reasonConstraints = "build-constraints"
	reasonCgo         = "cgo"
)

// Inventory is the tree's Go files as the engines will see them.
type Inventory struct {
	Analysed []string             `json:"analysed"`
	Skipped  []runner.SkippedFile `json:"skipped"`
}

func (i Inventory) empty() bool { return len(i.Analysed) == 0 && len(i.Skipped) == 0 }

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
// engines do not report on. A symlinked .go file is an error, because Go reads
// through it and the target may lie outside root; a symlinked directory is
// Skipped, because "./..." does not follow it.
func Scan(root string) (Inventory, error) {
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
				return filepath.SkipDir
			}
			return nil
		}
		ext := path.Ext(d.Name())
		if d.Type()&fs.ModeSymlink != 0 {
			return scanSymlink(&inv, p, rel, ext)
		}
		if !d.Type().IsRegular() || !strings.EqualFold(ext, ".go") {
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

// scanSymlink handles a symlink found by Scan.
func scanSymlink(inv *Inventory, p, rel, ext string) error {
	if ext == ".go" {
		return fmt.Errorf("%s is a symlinked Go file: it is read through the link and may point outside the tree", rel)
	}
	if strings.EqualFold(ext, ".go") {
		inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExtension})
		return nil
	}
	// A link to a directory hides every Go file below it; a link to anything
	// else, or a broken one, hides no Go source.
	if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
		return nil
	}
	inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonSymlink})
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
