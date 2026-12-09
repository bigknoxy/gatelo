package golang

import (
	"errors"
	"fmt"
	"go/version"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxNestedShown bounds the nested go.mod paths an error names.
const maxNestedShown = 10

// CheckModule fails closed on layouts the engines would only partly analyse.
// goRoot is the pinned Go toolchain; its VERSION file names the version.
//
//   - go.mod must be a regular file at root;
//   - go.work and go.work.sum are refused, because GOWORK=off would analyse
//     only the root module;
//   - a nested go.mod outside vendor and the directories the go tool ignores
//     is refused, because "./..." stops at module boundaries and its packages
//     would silently go unanalysed;
//   - the go directive must not be newer than the pinned toolchain.
func CheckModule(root, goRoot string) error {
	goMod := filepath.Join(root, "go.mod")
	fi, err := os.Lstat(goMod)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("no go.mod at tree root")
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return errors.New("go.mod at tree root is not a regular file")
	}
	for _, name := range []string{"go.work", "go.work.sum"} {
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			return errors.New("go.work workspaces unsupported; scan each module")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := checkNested(root); err != nil {
		return err
	}
	pinned, err := pinnedVersion(goRoot)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(goMod)
	if err != nil {
		return err
	}
	directive := goDirective(string(data))
	if directive == "" {
		return nil
	}
	want := "go" + directive
	if !version.IsValid(want) {
		return fmt.Errorf("go.mod has an invalid go directive %q", directive)
	}
	if version.Compare(want, pinned) > 0 {
		return fmt.Errorf("module requires go %s, gatelo pins go %s", directive, strings.TrimPrefix(pinned, "go"))
	}
	return nil
}

// checkNested refuses go.mod files below the root module.
func checkNested(root string) error {
	var found []string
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
			total++
			if len(found) < maxNestedShown {
				found = append(found, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if total == 0 {
		return nil
	}
	msg := "nested modules unsupported; scan each module separately (found " + strings.Join(found, ", ")
	if total > len(found) {
		msg += fmt.Sprintf(", and %d more", total-len(found))
	}
	return errors.New(msg + ")")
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
		line, _, _ = strings.Cut(line, "//")
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "go" {
			return f[1]
		}
	}
	return ""
}
