package scancmd

import (
	"strings"
	"testing"
)

const suppressedErrorSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"leak","level":"error","message":{"text":"found"},"suppressions":[{"kind":"inSource"}],"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src.go"},"region":{"startLine":2}}}]}]}]}`

func TestEngineSuppressionDoesNotPassGate(t *testing.T) {
	root, _ := testRepo(t)
	calls := fakeEngine(t, emit(suppressedErrorSARIF))
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if code != 1 || *calls != 1 || !strings.Contains(out, "Quality gate: FAILED") || strings.Contains(out, "Suppressed findings") {
		t.Fatalf("code=%d calls=%d\nstdout:\n%s\nstderr:\n%s", code, *calls, out, errs)
	}
	if !strings.Contains(errs, "1 suppressions in the analysed tree were ignored") {
		t.Fatalf("stderr:\n%s", errs)
	}
}

// Imported SARIF is not an engine run: its suppressions stay in effect.
func TestImportedSARIFSuppressionIsKept(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "in.sarif", suppressedErrorSARIF)
	code, out, errs := scan("--local", "--root", root, "--sarif", "in.sarif")
	if code != 0 || !strings.Contains(out, "Suppressed findings: 1\n") || strings.Contains(errs, "were ignored") {
		t.Fatalf("code=%d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	}
}
