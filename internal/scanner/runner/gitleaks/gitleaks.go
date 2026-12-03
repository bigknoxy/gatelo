// Package gitleaks adapts Gitleaks to the engine runner.
package gitleaks

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
)

// Adapter runs Gitleaks over a directory tree (not git history). The flags
// match the version pinned in engines.lock and must be rechecked on a bump.
//
// The analysed tree must not configure the scan: the configuration is pinned to
// the built-in rules, "gitleaks:allow" comments are ignored, and a tree with a
// .gitleaksignore file, which no flag switches off, is refused.
type Adapter struct{}

var (
	_ runner.Adapter         = Adapter{}
	_ runner.SeverityMapper  = Adapter{}
	_ runner.RawPathReporter = Adapter{}
	_ runner.Preparer        = Adapter{}
)

const (
	configName = "gitleaks.toml"
	// pinnedConfig loads the rules built into the pinned binary and nothing else.
	pinnedConfig = "[extend]\nuseDefault = true\n"
)

// Prepare refuses a root with a .gitleaksignore of any file type (symlinks are
// not followed), warns about a .gitleaks.toml, and writes the pinned
// configuration into dir.
func (Adapter) Prepare(root, dir string) ([]string, error) {
	exists := func(name string) (bool, error) {
		_, err := os.Lstat(filepath.Join(root, name))
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("checking for %s: %w", name, err)
		}
		return true, nil
	}
	var warnings []string
	found, err := exists(".gitleaks.toml")
	if err != nil {
		return nil, err
	}
	if found {
		warnings = append(warnings, ".gitleaks.toml in the analysed root is ignored; the built-in rules are used")
	}
	found, err = exists(".gitleaksignore")
	if err != nil {
		return warnings, err
	}
	if found {
		return warnings, errors.New("the analysed root contains .gitleaksignore, which Gitleaks cannot be told to ignore; remove it")
	}
	if err := os.WriteFile(filepath.Join(dir, configName), []byte(pinnedConfig), 0o600); err != nil {
		return warnings, fmt.Errorf("writing the Gitleaks configuration: %w", err)
	}
	return warnings, nil
}

// RawPaths reports that Gitleaks writes file paths without percent-encoding.
func (Adapter) RawPaths() bool { return true }

// Name is the engines.lock name.
func (Adapter) Name() string { return "gitleaks" }

// Argv builds the command line. The source is "." because the runner sets the
// working directory to root, which keeps reported paths relative.
//
// --redact=100 keeps secret values out of the SARIF file and the logs.
// --exit-code 0 makes the exit status independent of whether leaks were found.
// --config points at the file Prepare wrote next to out, which takes precedence
// over GITLEAKS_CONFIG and the tree's .gitleaks.toml.
func (Adapter) Argv(exe, _, out string) []string {
	return []string{
		exe, "dir",
		"--no-banner",
		"--redact=100",
		"--ignore-gitleaks-allow",
		"--config", filepath.Join(filepath.Dir(out), configName),
		"--exit-code", "0",
		"--report-format", "sarif",
		"--report-path", out,
		".",
	}
}

// Severity rates every leak major. Gitleaks reports no level in SARIF, which
// would import as minor and let a leaked secret pass the default gate.
func (Adapter) Severity(model.Finding) model.Severity { return model.SeverityMajor }

// Succeeded accepts only 0: with --exit-code 0 any other status is an error.
func (Adapter) Succeeded(code int) bool { return code == 0 }
