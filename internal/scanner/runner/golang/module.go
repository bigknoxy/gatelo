package golang

import (
	"errors"
	"fmt"
	"go/version"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"gatelo/internal/scanner/config"
)

// maxNestedShown bounds the nested go.mod paths an error names.
const maxNestedShown = 10

// CheckLayout fails closed on layouts the engines would only partly analyse,
// and returns the version of go.mod's go directive ("" when absent).
//
//   - go.mod must be a regular file at root;
//   - go.work and go.work.sum are refused, because GOWORK=off would analyse
//     only the root module;
//   - a nested go.mod outside vendor and the directories the go tool ignores
//     is refused, because "./..." stops at module boundaries and its packages
//     would silently go unanalysed.
//
// It does not compare the directive with the toolchain: the runtime directory
// is not known until Env. See CheckToolchain.
//
// A nested module whose go.mod path or directory matches a sources.exclude
// glob is not refused: its directory is returned in skip, and Scan records
// its Go files as skipped. Its findings would be dropped anyway, and "./..."
// never enters it.
func CheckLayout(root string, exclude []string) (directive string, skip []string, err error) {
	goMod := filepath.Join(root, "go.mod")
	fi, err := os.Lstat(goMod)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil, errors.New("no go.mod at tree root")
	case err != nil:
		return "", nil, err
	case !fi.Mode().IsRegular():
		return "", nil, errors.New("go.mod at tree root is not a regular file")
	}
	for _, name := range []string{"go.work", "go.work.sum"} {
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			return "", nil, errors.New("go.work workspaces unsupported; scan each module")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", nil, err
		}
	}
	if err := checkVendor(root); err != nil {
		return "", nil, err
	}
	skip, err = checkNested(root, exclude)
	if err != nil {
		return "", nil, err
	}
	data, err := os.ReadFile(goMod)
	if err != nil {
		return "", nil, err
	}
	if err := checkLocalReplacements(string(data)); err != nil {
		return "", nil, err
	}
	if err := checkVendorReplacements(root); err != nil {
		return "", nil, err
	}
	directive = goDirective(string(data))
	if directive != "" && !version.IsValid("go"+directive) {
		return "", nil, fmt.Errorf("go.mod has an invalid go directive %q", directive)
	}
	return directive, skip, nil
}

// checkVendor makes vendor/modules.txt safe to read: vendor must be a real
// directory without symlinks below it, and modules.txt a regular file. It
// opens nothing before every check has passed, because a symlink would send
// the read outside the tree and a FIFO would block it.
func checkVendor(root string) error {
	vendor := filepath.Join(root, "vendor")
	fi, err := os.Lstat(vendor)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case fi.Mode()&fs.ModeSymlink != 0:
		return errors.New("symlink in vendor unsupported: vendor")
	case !fi.IsDir():
		return nil
	}
	if err := checkVendorSymlinks(root, vendor); err != nil {
		return err
	}
	mi, err := os.Lstat(filepath.Join(vendor, "modules.txt"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !mi.Mode().IsRegular():
		return errors.New("vendor/modules.txt is not a regular file")
	}
	return nil
}

func checkVendorReplacements(root string) error {
	data, err := os.ReadFile(filepath.Join(root, "vendor", "modules.txt"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return checkVendorReplacementLines(string(data))
}

// CheckToolchain fails when directive (from CheckLayout) is newer than the
// pinned toolchain. goRoot is the toolchain's GOROOT; its VERSION file names
// the version.
func CheckToolchain(directive, goRoot string) error {
	pinned, err := pinnedVersion(goRoot)
	if err != nil {
		return err
	}
	if directive == "" {
		return nil
	}
	if version.Compare("go"+directive, pinned) > 0 {
		return fmt.Errorf("module requires go %s, gatelo pins go %s", directive, strings.TrimPrefix(pinned, "go"))
	}
	return nil
}

// checkNested refuses go.mod files below the root module.
func checkNested(root string, exclude []string) ([]string, error) {
	var found, skip, mods []string
	total := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "vendor" || ignoredDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			if rel == "go.mod" {
				return nil
			}
			mods = append(mods, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// A module is skipped when its go.mod or directory is excluded. A module
	// nested inside a skipped one is skipped with it: go list never enters it.
	for _, rel := range mods {
		if dir := path.Dir(rel); excludedPath(exclude, rel) || excludedPath(exclude, dir) {
			skip = append(skip, dir)
		}
	}
	var kept []string
	for _, rel := range mods {
		if dir := path.Dir(rel); underAny(skip, dir) {
			if !slices.Contains(skip, dir) {
				kept = append(kept, dir)
			}
			continue
		}
		total++
		if len(found) < maxNestedShown {
			found = append(found, rel)
		}
	}
	skip = append(skip, kept...)
	if total == 0 {
		return skip, nil
	}
	msg := "nested modules unsupported; scan each module separately (found " + strings.Join(found, ", ")
	if total > len(found) {
		msg += fmt.Sprintf(", and %d more", total-len(found))
	}
	return nil, errors.New(msg + ")")
}

// excludedPath reports whether p matches any sources.exclude glob. The globs
// were validated when the config loaded.
func excludedPath(exclude []string, p string) bool {
	for _, g := range exclude {
		if ok, _ := config.Match(g, p); ok {
			return true
		}
	}
	return false
}

// underAny reports whether rel is a dir in dirs or lies below one.
func underAny(dirs []string, rel string) bool {
	for _, d := range dirs {
		if rel == d || strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

// pinnedVersion reads the toolchain version, such as "go1.27.5", from the
// first line of goRoot/VERSION.
func pinnedVersion(goRoot string) (string, error) {
	data, err := os.ReadFile(filepath.Join(goRoot, "VERSION"))
	if err != nil {
		return "", fmt.Errorf("reading the Go toolchain VERSION: %w", err)
	}
	line, _, _ := strings.Cut(string(data), "\n")
	line = strings.TrimSpace(line)
	if !version.IsValid(line) {
		return "", fmt.Errorf("the Go toolchain VERSION file holds %q, not a Go version", line)
	}
	return line, nil
}

// goDirective returns the version of go.mod's "go" directive, or "".
func goDirective(mod string) string {
	for _, line := range strings.Split(mod, "\n") {
		toks, err := tokenizeLine(line)
		if err == nil && len(toks) == 2 && toks[0].isPunct("go") {
			return toks[1].text
		}
	}
	return ""
}
