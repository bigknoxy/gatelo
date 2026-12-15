// Package staticcheck adapts staticcheck to the engine runner.
package staticcheck

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/golang"
)

// Adapter runs staticcheck over the module at the tree root. The flags match
// the version pinned in engines.lock and must be rechecked on a bump (see the
// spike notes in golang/testdata/spike).
//
// The analysed tree must not configure the scan. -checks on the command line
// overrides the tree's staticcheck.conf (spike Q1), so the check set is given
// explicitly: every check except the package-comment and naming style checks
// that fire on most code. -show-ignored reports //lint:ignore'd findings
// marked suppressed; the runner clears suppressions, so they stay findings.
type Adapter struct {
	// Exclude is sources.exclude: nested modules it matches are skipped
	// rather than refused.
	Exclude []string
}

var (
	_ runner.Adapter          = Adapter{}
	_ runner.Applicability    = Adapter{}
	_ runner.Preparer         = Adapter{}
	_ runner.EnvProvider      = Adapter{}
	_ runner.StdoutReporter   = Adapter{}
	_ runner.Validator        = Adapter{}
	_ runner.StderrChecker    = Adapter{}
	_ runner.CoverageReporter = Adapter{}
)

// checks is "all" minus the style checks ST1000 (package comment), ST1003
// (naming), ST1016, ST1020-ST1023 (doc comment form, receiver names).
const checks = "all,-ST1000,-ST1003,-ST1016,-ST1020,-ST1021,-ST1022,-ST1023"

// Name is the engines.lock name.
func (Adapter) Name() string { return "staticcheck" }

// Argv builds the command line. The working directory is root. SARIF goes to
// stdout, so out is unused.
func (Adapter) Argv(exe, _, _ string) []string {
	return []string{exe, "-f", "sarif", "-tests=true", "-show-ignored", "-checks", checks, "./..."}
}

// Stdout: staticcheck writes SARIF to stdout.
func (Adapter) Stdout() runner.StdoutMode { return runner.StdoutIsSARIF }

// Succeeded accepts only 0: under -f sarif staticcheck exits 0 for a clean
// tree, for findings and for compile errors alike (spike Q3).
func (Adapter) Succeeded(code int) bool { return code == 0 }

// Applies reports whether the tree has a Go file.
func (Adapter) Applies(root string) (bool, string, error) { return golang.Applies(root) }

// Prepare checks the module layout and records the inventory.
func (a Adapter) Prepare(root, dir string) ([]string, error) {
	return nil, golang.Prepare(root, dir, a.Exclude)
}

// Env is the hermetic Go environment.
func (Adapter) Env(in runner.EnvInput) ([]string, error) { return golang.Env(in) }

// Preflight cross-checks Go's loaded file set against the shared inventory.
func (Adapter) Preflight(ctx context.Context, root string, in runner.EnvInput) error {
	return golang.VerifyInventory(ctx, root, in)
}

// Coverage reports the inventory Prepare recorded.
func (Adapter) Coverage(v runner.Validation) (runner.Coverage, error) { return golang.Coverage(v) }

// CheckStderrLine fails the run on staticcheck's `matched no packages` warning:
// it exits 0 and prints nothing else, so no Go package was analysed even
// though the inventory may list files as analysed. A tree whose only Go files
// need cgo, which is off, fails here too: it fails closed.
func (Adapter) CheckStderrLine(line string) error {
	if strings.Contains(line, "matched no packages") {
		return errors.New("staticcheck matched no packages; no Go package was analysed")
	}
	return nil
}

// Validate fails the run when a package did not load. staticcheck reports that
// as a finding with rule "compile" and still exits 0, so the package was not
// analysed.
func (Adapter) Validate(v runner.Validation) ([]string, error) {
	for _, f := range v.Findings {
		if f.EngineRuleID != golang.CompileRule {
			continue
		}
		reason := f.Message
		if hint := golang.ClassifyLoadError(f.Message); hint != "" {
			reason = hint
		}
		return nil, fmt.Errorf("staticcheck could not load %s: %s", f.Location.Path, reason)
	}
	return nil, nil
}
