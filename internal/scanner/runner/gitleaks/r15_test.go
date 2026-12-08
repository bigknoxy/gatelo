package gitleaks

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
)

// R15: the Gitleaks adapter must not implement optional hooks it does not use.
// Gitleaks runs with the runner's allow-listed environment and adds nothing,
// needs no extra validation or stderr check, and maps severity per finding.
func TestR15_GitleaksOptionalInterfaces(t *testing.T) {
	var v any = Adapter{}
	for name, ok := range map[string]bool{
		"Validator":            is[runner.Validator](v),
		"StderrChecker":        is[runner.StderrChecker](v),
		"EngineSeverityMapper": is[runner.EngineSeverityMapper](v),
		"EnvProvider":          is[runner.EnvProvider](v),
	} {
		if ok {
			t.Errorf("gitleaks Adapter must not implement runner.%s", name)
		}
	}
}

func is[T any](v any) bool { _, ok := v.(T); return ok }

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
		filepath.Join("/tmp", "gitleaks.toml"), // the adapter joins with the OS separator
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
