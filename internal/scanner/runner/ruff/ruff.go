// Package ruff adapts Ruff to the engine runner.
package ruff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gatelo/internal/scanner/runner"
)

// Adapter runs "ruff check" over a directory tree. The flags match the version
// pinned in engines.lock and must be rechecked on a bump.
//
// As with Gitleaks, the analysed tree must not configure the scan: --isolated
// ignores every pyproject.toml, ruff.toml and .ruff.toml, so Ruff's built-in
// default rules apply; --ignore-noqa ignores "# noqa" directives; and neither
// .gitignore nor Ruff's default exclusions (.venv, build, node_modules, ...)
// hide a file. Ruff then lints exactly the .py and .pyi files of the tree.
type Adapter struct{}

var (
	_ runner.Adapter          = Adapter{}
	_ runner.Applicability    = Adapter{}
	_ runner.Preparer         = Adapter{}
	_ runner.StderrChecker    = Adapter{}
	_ runner.Validator        = Adapter{}
	_ runner.CoverageReporter = Adapter{}
)

const inventoryName = "ruff-inventory.json"

// Skip reasons.
const (
	reasonNotebook  = "notebook"
	reasonExtension = "extension"
)

// Name is the engines.lock name.
func (Adapter) Name() string { return "ruff" }

// Argv builds the command line. The source is "." because the runner sets the
// working directory to root.
//
// --no-cache keeps Ruff from writing .ruff_cache into the tree.
// --exit-zero makes the exit status independent of whether violations were found.
// The include override leaves out notebooks (their line numbers do not map to
// the file) and pyproject.toml, which Ruff would otherwise lint.
func (Adapter) Argv(exe, _, out string) []string {
	return []string{
		exe, "check",
		"--no-cache",
		"--exit-zero",
		"--isolated",
		"--ignore-noqa",
		"--no-respect-gitignore",
		"--config", "exclude = []",
		"--config", `include = ["*.py", "*.pyi"]`,
		"--output-format=sarif",
		"--output-file", out,
		".",
	}
}

// Succeeded accepts only 0: with --exit-zero any other status is an error.
func (Adapter) Succeeded(code int) bool { return code == 0 }

// inventory is the tree's Python files as Ruff will see them.
type inventory struct {
	Analysed []string             `json:"analysed"`
	Skipped  []runner.SkippedFile `json:"skipped"`
}

func (i inventory) empty() bool { return len(i.Analysed) == 0 && len(i.Skipped) == 0 }

// scan walks root without following symlinks. Only regular files count:
// Ruff's include globs match case-sensitively, so a case variant such as
// "A.PY", or an extensionless script with a Python shebang, is a look-alike
// Ruff will not lint.
func scan(root string) (inventory, error) {
	var inv inventory
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		ext := filepath.Ext(d.Name())
		switch {
		case ext == ".py" || ext == ".pyi":
			inv.Analysed = append(inv.Analysed, rel)
		case ext == ".ipynb":
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonNotebook})
		case strings.EqualFold(ext, ".py") || strings.EqualFold(ext, ".pyi") || strings.EqualFold(ext, ".ipynb"):
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExtension})
		case ext == "":
			python, err := pythonShebang(p)
			if err != nil {
				return err
			}
			if python {
				inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExtension})
			}
		}
		return nil
	})
	return inv, err
}

// pythonShebang reports whether the file's first line is a shebang naming python.
func pythonShebang(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, 256)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	line, _, _ := bytes.Cut(buf[:n], []byte("\n"))
	return bytes.HasPrefix(line, []byte("#!")) && bytes.Contains(line, []byte("python")), nil
}

// Applies reports whether the tree has a Python file or a look-alike.
func (Adapter) Applies(root string) (bool, string, error) {
	inv, err := scan(root)
	if err != nil {
		return false, "", err
	}
	if inv.empty() {
		return false, "no Python files (.py, .pyi, .ipynb or python shebang scripts)", nil
	}
	return true, "", nil
}

// Prepare records the inventory in dir for Coverage.
func (Adapter) Prepare(root, dir string) ([]string, error) {
	inv, err := scan(root)
	if err != nil {
		return nil, fmt.Errorf("listing Python files: %w", err)
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, inventoryName), data, 0o600); err != nil {
		return nil, fmt.Errorf("writing the Ruff inventory: %w", err)
	}
	return nil, nil
}

// CheckStderrLine fails the run when Ruff could not walk part of the tree.
// Ruff reports that only on stderr ("warning: Encountered error: ...") and
// still exits 0, so the files below are silently not linted.
func (Adapter) CheckStderrLine(line string) error {
	if strings.Contains(line, "Encountered error") {
		return errors.New("ruff could not read part of the tree: " + strings.TrimSpace(line))
	}
	return nil
}

// ioErrorRule is the rule Ruff reports, as a finding, for a file it found but
// could not read or decode. Such a file was not analysed.
const ioErrorRule = "E902"

// Validate fails the run when Ruff could not read a file.
func (Adapter) Validate(v runner.Validation) ([]string, error) {
	for _, f := range v.Findings {
		if f.EngineRuleID == ioErrorRule {
			return nil, fmt.Errorf("ruff could not read %s: %s", f.Location.Path, f.Message)
		}
	}
	return nil, nil
}

// Coverage reports the inventory Prepare recorded.
func (Adapter) Coverage(v runner.Validation) (runner.Coverage, error) {
	data, err := os.ReadFile(filepath.Join(v.Dir, inventoryName))
	if err != nil {
		return runner.Coverage{}, err
	}
	var inv inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return runner.Coverage{}, fmt.Errorf("reading the Ruff inventory: %w", err)
	}
	return runner.Coverage{Known: true, Analysed: inv.Analysed, Skipped: inv.Skipped}, nil
}
