//go:build engines

package scancmd

import (
	"path/filepath"
	"strings"
	"testing"
)

// These tests download and run the pinned ESLint (provisioning needs the
// network). Run them with: go test -tags engines -run ESLint ./internal/scanner/scancmd/

// A mixed JS/TS tree is analysed. A repo eslint.config.js that would throw is
// not executed, and an eslint-disable comment must not hide eval.
func TestESLintRealEngineMixedTree(t *testing.T) {
	t.Setenv("GATELO_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	root := t.TempDir()
	write(t, root, "eslint.config.js", "throw new Error('repo config executed');\n")
	write(t, root, "app.js", "// eslint-disable-next-line no-eval\neval('1');\n")
	write(t, root, "lib/util.ts", "export const n: number = 1;\n")
	write(t, root, "ui/view.tsx", "export const V = () => <div />;\n")
	write(t, root, "node_modules/dep/index.js", "eval('x');\n")
	code, out, errs := scan("--local", "--root", root, "--engine", "eslint", "--out", "o.sarif")
	t.Logf("code=%d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	requireESLintProvisioned(t, errs)
	if code == 2 || !strings.Contains(errs, "status=ok") {
		t.Fatal("eslint did not run to completion")
	}
	if !strings.Contains(errs, "findings=1 ") {
		t.Errorf("want one no-eval finding (directive ignored, node_modules skipped)")
	}
}

// A file ESLint cannot parse fails the run: the gate is not evaluated.
func TestESLintRealEngineParseErrorFailsRun(t *testing.T) {
	t.Setenv("GATELO_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	root := t.TempDir()
	write(t, root, "ok.ts", "export const n: number = 1;\n")
	write(t, root, "broken.js", "function (\n")
	code, _, errs := scan("--local", "--root", root, "--engine", "eslint", "--out", "o.sarif")
	t.Logf("code=%d\nstderr:\n%s", code, errs)
	requireESLintProvisioned(t, errs)
	if code != 2 || !strings.Contains(errs, "analysis incomplete") {
		t.Fatalf("parse error did not fail the run (code %d)", code)
	}
}

// requireESLintProvisioned stops the test, naming the cause, when the pinned
// engine or its node runtime could not be provisioned.
func requireESLintProvisioned(t *testing.T, errs string) {
	t.Helper()
	if strings.Contains(errs, "provisioning:") {
		t.Fatalf("eslint or its node runtime did not provision: %s", errs)
	}
}
