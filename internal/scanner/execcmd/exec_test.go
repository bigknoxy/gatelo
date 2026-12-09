package execcmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess is the "build": it records one project the way the
// injected MSBuild targets would. It is not a test.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GATELO_TEST_HELPER") != "1" {
		return
	}
	out := os.Getenv("GateloOutDir")
	if out == "" || os.Getenv("CustomBeforeMicrosoftCommonProps") == "" || os.Getenv("GateloDisableTwae") != "true" {
		os.Exit(9)
	}
	if os.Getenv("GATELO_TEST_FAIL") == "1" {
		os.Exit(3)
	}
	root := os.Getenv("GATELO_TEST_ROOT")
	start := time.Now()
	writeProj(t, out, start.Add(-time.Second), proj{key: "h1", project: filepath.Join(root, "app.csproj"), tfm: "net10.0",
		compile: []string{filepath.Join(root, "a.cs")}, analyzer: []string{netAnalyzer, csAnalyzer}, sarif: sarifDoc("")})
	os.Exit(0)
}

func helperArgs() []string {
	return []string{os.Args[0], "-test.run=^TestHelperProcess$"}
}

func runExec(t *testing.T, root, out string, fail bool, extra ...string) (int, string) {
	t.Helper()
	t.Setenv("GATELO_TEST_HELPER", "1")
	t.Setenv("GATELO_TEST_ROOT", root)
	if fail {
		t.Setenv("GATELO_TEST_FAIL", "1")
	}
	var stdout, stderr bytes.Buffer
	args := append([]string{"--root", root, "--out", out, "--sdk-analyzers"}, extra...)
	args = append(args, "--")
	args = append(args, helperArgs()...)
	code := Run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String() + stderr.String()
}

func TestExecCollectsEvidence(t *testing.T) {
	root := tree(t, "a.cs")
	out := filepath.Join(t.TempDir(), "exec")
	code, log := runExec(t, root, out, false)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, log)
	}
	for _, f := range []string{"merged.sarif", "bundle.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("%s: %v\n%s", f, err, log)
		}
	}
	if !strings.Contains(log, "ErrorLog") || !strings.Contains(log, "network") || !strings.Contains(log, TrustNotice) {
		t.Errorf("missing warnings in:\n%s", log)
	}
}

func TestExecBuildFailureIsExit2(t *testing.T) {
	root := tree(t, "a.cs")
	out := filepath.Join(t.TempDir(), "exec")
	code, log := runExec(t, root, out, true)
	if code != 2 {
		t.Fatalf("exit %d, want 2:\n%s", code, log)
	}
	if _, err := os.Stat(filepath.Join(out, "merged.sarif")); err == nil {
		t.Error("merged.sarif written for a failed build")
	}
	if !strings.Contains(log, "exited 3") {
		t.Errorf("build exit code not reported:\n%s", log)
	}
}

func TestExecNeedsCommand(t *testing.T) {
	var so, se bytes.Buffer
	if code := Run(context.Background(), []string{"--sdk-analyzers"}, &so, &se); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
}

func TestExecUnknownEngine(t *testing.T) {
	var so, se bytes.Buffer
	if code := Run(context.Background(), []string{"--engine", "nope", "--", "true"}, &so, &se); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
}
