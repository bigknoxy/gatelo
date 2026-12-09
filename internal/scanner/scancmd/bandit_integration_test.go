//go:build engines

package scancmd

import (
	"path/filepath"
	"strings"
	"testing"
)

// These tests download and run the pinned Bandit (provisioning needs the
// network). Run them with: go test -tags engines -run Bandit ./internal/scanner/scancmd/

// A repo .bandit that skips B105 must not suppress it, and "# nosec" must not
// either: both findings are reported.
func TestBanditRealEngineIgnoresRepoConfig(t *testing.T) {
	t.Setenv("GATELO_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	root := t.TempDir()
	write(t, root, ".bandit", "[bandit]\nskips = B105\n")
	write(t, root, "app.py", "password = \"hunter2\"\nsecret = \"hunter3\"  # nosec\n")
	code, out, errs := scan("--local", "--root", root, "--engine", "bandit", "--out", "o.sarif")
	t.Logf("code=%d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	requireProvisioned(t, errs)
	if code == 2 || !strings.Contains(errs, "status=ok") {
		t.Fatal("bandit did not run to completion")
	}
	if !strings.Contains(errs, "findings=2 ") {
		t.Errorf("want both B105 findings (repo config and nosec ignored)")
	}
}

// A file Bandit cannot parse fails the run: the gate is not evaluated.
func TestBanditRealEngineSyntaxErrorFailsRun(t *testing.T) {
	t.Setenv("GATELO_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	root := t.TempDir()
	write(t, root, "broken.py", "def (:\n")
	code, _, errs := scan("--local", "--root", root, "--engine", "bandit", "--out", "o.sarif")
	t.Logf("code=%d\nstderr:\n%s", code, errs)
	requireProvisioned(t, errs)
	if code != 2 || !strings.Contains(errs, "analysis incomplete") {
		t.Fatalf("syntax error did not fail the run (code %d)", code)
	}
}

// requireProvisioned stops the test, naming the cause, when the pinned engine
// or its runtime could not be provisioned, so a lock problem is not reported as
// a Bandit result.
func requireProvisioned(t *testing.T, errs string) {
	t.Helper()
	if strings.Contains(errs, "provisioning:") {
		t.Fatalf("bandit or its python runtime did not provision: %s", errs)
	}
}
