package golang

import (
	"strings"
	"testing"
)

func TestClassifyLoadError(t *testing.T) {
	const hint = "dependencies not available offline: run `go mod vendor`, or `go mod download` with GATELO_GOMODCACHE=<dir>"
	hits := []string{
		"missing go.sum entry for module providing package example.org/ext (imported by example.com/m); to add:\n\tgo get example.com/m",
		"m.go:3:8: cannot find module providing package example.org/ext",
		"example.org/ext@v1.0.0: module lookup disabled by GOPROXY=off",
		"no required module provides package example.org/ext; to add it:\n\tgo get example.org/ext",
	}
	for _, h := range hits {
		if got := ClassifyLoadError(h); got != hint {
			t.Errorf("%q: got %q", h, got)
		}
	}
	for _, miss := range []string{"", "syntax error: unexpected {, expected )", "./m.go:3:11: undefined: x"} {
		if got := ClassifyLoadError(miss); got != "" {
			t.Errorf("%q: got %q", miss, got)
		}
	}
	if !strings.Contains(hint, "go mod vendor") {
		t.Fatal("hint")
	}
}

func TestStderrLoadError(t *testing.T) {
	yes := []string{
		"[gosec] 2026/12/08 23:52:05 Error building the SSA representation of the package m: package m has type errors, skipping SSA analysis, no ssa result",
		"[gosec] 2026/12/08 23:52:05 Error building the SSA representation of the package m: package m has type errors, skipping SSA analysis, no ssa result\r",
		"[gosec] x package m has type errors \r\n",
		"Error building the SSA representation of the package m  ",
	}
	for _, l := range yes {
		if !StderrLoadError(l) {
			t.Errorf("%q not flagged", l)
		}
	}
	no := []string{
		"",
		"[gosec] 2026/12/08 23:52:05 Including rules: default",
		"[gosec] 2026/12/08 23:52:05 Excluding rules: default",
		"[gosec] 2026/12/08 23:52:05 Import directory: ROOT/syntaxerr",
		"[gosec] 2026/12/08 23:52:05 Checking package: m",
		"[gosec] 2026/12/08 23:52:05 Checking file: ROOT/syntaxerr/m.go",
	}
	for _, l := range no {
		if StderrLoadError(l) {
			t.Errorf("%q flagged", l)
		}
	}
}

func TestCompileRule(t *testing.T) {
	if CompileRule != "compile" {
		t.Fatal(CompileRule)
	}
}
