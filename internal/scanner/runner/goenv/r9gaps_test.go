package goenv

import (
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/runner"
)

// r9GapsEnvReadonlySucceeds (T1 / SHOULD-FIX 4): Env called with mod mode
// readonly and valid absolute inputs taken from t.TempDir() succeeds, and the
// GOFLAGS entry in the result contains -mod=readonly. This is the test that
// kills the "reject readonly mode" mutant, which previously survived.
func TestR9GapsT1EnvReadonlySucceeds(t *testing.T) {
	in := runner.EnvInput{
		Dir:      t.TempDir(),
		Runtimes: map[string]string{"go": filepath.Join(t.TempDir(), "go")},
	}
	got, err := Env(in, "readonly", "")
	if err != nil {
		t.Fatalf("Env(readonly) error = %v, want success", err)
	}

	found := false
	var goflags string
	for _, e := range got {
		if strings.HasPrefix(e, "GOFLAGS=") {
			goflags = e
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Env(readonly) = %#v, want a GOFLAGS entry", got)
	}
	if !strings.Contains(goflags, "-mod=readonly") {
		t.Fatalf("GOFLAGS entry = %q, want it to contain -mod=readonly", goflags)
	}
}

// r9GapsEnvErrorCases (T2 / SHOULD-FIX 5): for every Env error case the
// fixture is built from t.TempDir() (never a hard-coded slash path), and each
// case asserts the error message contains a phrase specific to the check that
// fired, so deleting that check makes the matching subtest fail.
func TestR9GapsT2EnvErrorCases(t *testing.T) {
	dir := t.TempDir()
	goRoot := filepath.Join(t.TempDir(), "go")
	sep := string(filepath.ListSeparator)

	tests := []struct {
		name string
		in   runner.EnvInput
		// modMode is the module mode passed to Env.
		modMode string
		// wantWord is a phrase specific to the check that must fire.
		wantWord string
	}{
		{
			name:     "empty dir",
			in:       runner.EnvInput{Runtimes: map[string]string{"go": goRoot}},
			modMode:  "readonly",
			wantWord: "environment directory must be absolute",
		},
		{
			name:     "relative dir",
			in:       runner.EnvInput{Dir: "run", Runtimes: map[string]string{"go": goRoot}},
			modMode:  "readonly",
			wantWord: "environment directory must be absolute",
		},
		{
			name:     "list separator in dir",
			in:       runner.EnvInput{Dir: dir + sep + "b", Runtimes: map[string]string{"go": goRoot}},
			modMode:  "readonly",
			wantWord: "environment directory contains a list separator, NUL or newline",
		},
		{
			name:     "newline in dir",
			in:       runner.EnvInput{Dir: dir + "\n", Runtimes: map[string]string{"go": goRoot}},
			modMode:  "readonly",
			wantWord: "environment directory contains a list separator, NUL or newline",
		},
		{
			name:     "missing runtime",
			in:       runner.EnvInput{Dir: dir},
			modMode:  "readonly",
			wantWord: "runtime directory must be present and absolute",
		},
		{
			name:     "empty runtime",
			in:       runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": ""}},
			modMode:  "readonly",
			wantWord: "runtime directory must be present and absolute",
		},
		{
			name:     "relative runtime",
			in:       runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": "go"}},
			modMode:  "readonly",
			wantWord: "runtime directory must be present and absolute",
		},
		{
			name:     "list separator in goRoot",
			in:       runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": goRoot + sep + "x"}},
			modMode:  "readonly",
			wantWord: "runtime directory contains a list separator, NUL or newline",
		},
		{
			name:     "newline in goRoot",
			in:       runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": goRoot + "\n"}},
			modMode:  "readonly",
			wantWord: "runtime directory contains a list separator, NUL or newline",
		},
		{
			name: "unclean goRoot",
			in: runner.EnvInput{
				Dir:      dir,
				Runtimes: map[string]string{"go": goRoot + string(filepath.Separator) + "l" + string(filepath.Separator) + ".." + string(filepath.Separator) + "go"},
			},
			modMode:  "readonly",
			wantWord: "runtime directory must be clean",
		},
		{
			name:     "invalid mod mode",
			in:       runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": goRoot}},
			modMode:  "mod",
			wantWord: "invalid Go module mode",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Env(tt.in, tt.modMode, "")
			if err == nil {
				t.Fatalf("Env() error = nil, want an error containing %q", tt.wantWord)
			}
			if !strings.Contains(err.Error(), tt.wantWord) {
				t.Fatalf("Env() error = %q, want it to contain %q", err.Error(), tt.wantWord)
			}
		})
	}
}
