package gitleaks

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
)

// R15: negative interface checks.
//
// These confirm the Gitleaks adapter does NOT implement interfaces it should not
// implement. The four interfaces below do not yet exist in the runner package;
// each is named in a TODO so that when the interface is added, a real assertion
// can be uncommented.

// TODO(runner.Validator): when runner.Validator exists, assert:
//   var v interface{} = Adapter{}
//   if _, ok := v.(runner.Validator); ok { t.Fatal("gitleaks Adapter must not implement runner.Validator") }

// TODO(runner.StderrChecker): when runner.StderrChecker exists, assert:
//   var v interface{} = Adapter{}
//   if _, ok := v.(runner.StderrChecker); ok { t.Fatal("gitleaks Adapter must not implement runner.StderrChecker") }

// TODO(runner.EngineSeverityMapper): when runner.EngineSeverityMapper exists, assert:
//   var v interface{} = Adapter{}
//   if _, ok := v.(runner.EngineSeverityMapper); ok { t.Fatal("gitleaks Adapter must not implement runner.EngineSeverityMapper") }

// TODO(runner.EnvProvider): when runner.EnvProvider exists, assert:
//   var v interface{} = Adapter{}
//   if _, ok := v.(runner.EnvProvider); ok { t.Fatal("gitleaks Adapter must not implement runner.EnvProvider") }

// R15: pin the exact argv the adapter builds.
func TestR15_GitleaksArgvPinned(t *testing.T) {
	got := Adapter{}.Argv("/x/gitleaks", "/repo", "/tmp/o.sarif")
	want := []string{
		"/x/gitleaks",
		"dir",
		"--no-banner",
		"--redact=100",
		"--ignore-gitleaks-allow",
		"--config",
		"/tmp/gitleaks.toml",
		"--exit-code",
		"0",
		"--report-format",
		"sarif",
		"--report-path",
		"/tmp/o.sarif",
		".",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv mismatch:\n  got:  %v\n  want: %v", got, want)
	}
}

// R15: pin the severity the adapter returns.
func TestR15_GitleaksSeverityPinned(t *testing.T) {
	got := Adapter{}.Severity(model.Finding{})
	want := model.SeverityMajor
	if got != want {
		t.Fatalf("severity mismatch:\n  got:  %q\n  want: %q", got, want)
	}
}

// R15: pin Prepare output for a clean root.
func TestR15_GitleaksPrepareClean(t *testing.T) {
	root := t.TempDir()
	dir := t.TempDir()

	warnings, err := Adapter{}.Prepare(root, dir)
	if err != nil {
		t.Fatalf("Prepare returned error on clean root: %v", err)
	}
	// On a clean root (no .gitleaks.toml, no .gitleaksignore), warnings is nil.
	want := []string(nil)
	if !reflect.DeepEqual(warnings, want) {
		t.Fatalf("warnings mismatch:\n  got:  %v\n  want: %v", warnings, want)
	}

	// The pinned config file must have been written.
	cfgPath := filepath.Join(dir, "gitleaks.toml")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("expected config file at %s: %v", cfgPath, err)
	}
	wantConfig := "[extend]\nuseDefault = true\n"
	if string(data) != wantConfig {
		t.Fatalf("config content mismatch:\n  got:  %q\n  want: %q", string(data), wantConfig)
	}
}

// R15: pin Prepare warning when .gitleaks.toml exists in the root.
func TestR15_GitleaksPrepareTreeConfigWarning(t *testing.T) {
	root := t.TempDir()
	dir := t.TempDir()

	// Create .gitleaks.toml in the root.
	if err := os.WriteFile(filepath.Join(root, ".gitleaks.toml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	warnings, err := Adapter{}.Prepare(root, dir)
	if err != nil {
		t.Fatalf("Prepare returned unexpected error: %v", err)
	}
	want := []string{".gitleaks.toml in the analysed root is ignored; the built-in rules are used"}
	if !reflect.DeepEqual(warnings, want) {
		t.Fatalf("warnings mismatch:\n  got:  %v\n  want: %v", warnings, want)
	}
}

// Ensure the adapter still implements the interfaces it should.
var (
	_ runner.Adapter        = Adapter{}
	_ runner.SeverityMapper = Adapter{}
	_ runner.Preparer       = Adapter{}
)
