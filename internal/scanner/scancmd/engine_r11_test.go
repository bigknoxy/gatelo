package scancmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gatelo/internal/scanner/engines"
	"gatelo/internal/scanner/runner"
)

// stubAdapters replaces the package adapter table for one test.
func stubAdapters(t *testing.T, a []runner.Adapter) {
	t.Helper()
	old := adapters
	adapters = a
	t.Cleanup(func() { adapters = old })
}

// notApplicableEngine reports the tree as not applicable, so it must neither be
// provisioned nor run.
type notApplicableEngine struct {
	name   string
	reason string
}

func (e notApplicableEngine) Name() string                        { return e.name }
func (e notApplicableEngine) Argv(exe, root, out string) []string { return []string{exe} }
func (e notApplicableEngine) Succeeded(int) bool                  { return true }
func (e notApplicableEngine) Applies(string) (bool, string, error) {
	return false, e.reason, nil
}

// applyingEngine returns an error from its applicability check, which fails the
// scan.
type applyingEngine struct{ name string }

func (e applyingEngine) Name() string                        { return e.name }
func (e applyingEngine) Argv(exe, root, out string) []string { return []string{exe} }
func (e applyingEngine) Succeeded(int) bool                  { return true }
func (e applyingEngine) Applies(string) (bool, string, error) {
	return false, "", errors.New("boom")
}

// plainEngine has no Applicability hook, so it always runs.
type plainEngine struct{ name string }

func (e plainEngine) Name() string { return e.name }
func (e plainEngine) Argv(exe, root, out string) []string {
	return []string{exe, "--report-path", out, "."}
}
func (e plainEngine) Succeeded(int) bool { return true }

// writeShellEngine writes a fake engine that emits body and returns its path.
func writeShellEngine(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	exe := filepath.Join(t.TempDir(), "engine")
	script := "#!/bin/sh\nwhile [ \"$1\" != --report-path ]; do shift; done\nout=$2\n" + body + "\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return exe
}

// A not-applicable engine is never provisioned (mutant: provision before
// CheckApplies).
func TestNotApplicableEngineIsNotProvisioned(t *testing.T) {
	root, _ := testRepo(t)
	calls := new(int)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		*calls++
		return engines.Provisioned{}, errors.New("must not be provisioned")
	})
	stubAdapters(t, []runner.Adapter{notApplicableEngine{name: "gosec", reason: "no Go files"}})
	code, out, errs := scan("--local", "--root", root, "--engine", "gosec")
	if *calls != 0 {
		t.Fatalf("provision called %d times, want 0", *calls)
	}
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	if !strings.Contains(out, "Not-applicable engines: gosec") {
		t.Fatalf("stdout lacks the not-applicable list: %s", out)
	}
}

// An applicability error fails the scan with exit 2 and never provisions
// (mutant: ignore the Applies error).
func TestAppliesErrorFailsScan(t *testing.T) {
	root, _ := testRepo(t)
	calls := new(int)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		*calls++
		return engines.Provisioned{}, nil
	})
	stubAdapters(t, []runner.Adapter{applyingEngine{name: "gosec"}})
	code, out, errs := scan("--local", "--root", root, "--engine", "gosec")
	if *calls != 0 {
		t.Fatalf("provision called %d times, want 0", *calls)
	}
	if code != 2 || out != "" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	for _, want := range []string{"applicability:", "gate was not evaluated"} {
		if !strings.Contains(errs, want) {
			t.Errorf("stderr lacks %q: %s", want, errs)
		}
	}
}

// After a not-applicable engine the next engine still runs.
func TestNotApplicableNextEngineRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	root, _ := testRepo(t)
	write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\n")
	exe := writeShellEngine(t, emit(leakSARIF))
	calls := new(int)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		*calls++
		return engines.Provisioned{Version: "1.2.3", Exe: exe}, nil
	})
	stubAdapters(t, []runner.Adapter{
		notApplicableEngine{name: "gosec", reason: "no Go files"},
		plainEngine{name: "gitleaks"},
	})
	code, out, errs := scan("--local", "--root", root, "--engine", "gosec", "--engine", "gitleaks")
	if *calls != 1 {
		t.Fatalf("provision called %d times, want 1 (only for gitleaks)", *calls)
	}
	if code != 0 {
		t.Fatalf("code=%d out=%s errs=%s", code, out, errs)
	}
	if !strings.Contains(errs, "engine gosec not applicable: no Go files") {
		t.Errorf("stderr lacks the not-applicable line: %s", errs)
	}
	if !strings.Contains(errs, "engine gitleaks version=1.2.3 status=ok findings=1") {
		t.Errorf("stderr lacks the second engine run: %s", errs)
	}
	if !strings.Contains(out, "Not-applicable engines: gosec") {
		t.Errorf("stdout lacks the not-applicable list: %s", out)
	}
}

// The summary names a not-applicable engine and never counts it as clean
// (mutant: treat not-applicable as OK in the summary).
func TestNotApplicableSummaryLine(t *testing.T) {
	root, _ := testRepo(t)
	calls := new(int)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		*calls++
		return engines.Provisioned{}, nil
	})
	stubAdapters(t, []runner.Adapter{notApplicableEngine{name: "gosec", reason: "no Go files"}})
	code, out, errs := scan("--local", "--root", root, "--engine", "gosec")
	if *calls != 0 || code != 0 {
		t.Fatalf("calls=%d code=%d stderr=%s", *calls, code, errs)
	}
	if !strings.Contains(out, "Not-applicable engines: gosec") {
		t.Fatalf("stdout lacks the not-applicable list: %s", out)
	}
	if !strings.Contains(out, "Quality gate:") {
		t.Errorf("stdout lacks the gate line: %s", out)
	}
}

// An engine without the Applicability hook behaves exactly as before: it is
// provisioned, run, and is never reported not applicable.
func TestEngineWithoutAppliesRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	root, _ := testRepo(t)
	write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\n")
	exe := writeShellEngine(t, emit(leakSARIF))
	calls := new(int)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		*calls++
		return engines.Provisioned{Version: "1.2.3", Exe: exe}, nil
	})
	stubAdapters(t, []runner.Adapter{plainEngine{name: "gitleaks"}})
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if *calls != 1 || code != 0 {
		t.Fatalf("calls=%d code=%d out=%s errs=%s", *calls, code, out, errs)
	}
	if !strings.Contains(errs, "engine gitleaks version=1.2.3 status=ok findings=1") {
		t.Errorf("stderr lacks the engine run: %s", errs)
	}
	if strings.Contains(out, "Not-applicable") || strings.Contains(errs, "not applicable") {
		t.Fatalf("an engine without the hook was reported not applicable:\n%s\n%s", out, errs)
	}
}

// rootRecorder records the root its applicability check is given.
type rootRecorder struct{ got *string }

func (e rootRecorder) Name() string                        { return "rec" }
func (e rootRecorder) Argv(exe, root, out string) []string { return []string{exe} }
func (e rootRecorder) Succeeded(int) bool                  { return true }
func (e rootRecorder) Applies(root string) (bool, string, error) {
	*e.got = root
	return false, "recorded", nil
}

// A --root that is a symlink is resolved before applicability checks, because
// filepath.WalkDir does not descend into a symlink given as its root (mutant:
// drop the EvalSymlinks in Run).
func TestSymlinkRootResolvedBeforeApplies(t *testing.T) {
	root, _ := testRepo(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Skip("symlink:", err)
	}
	want, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	got := new(string)
	stubAdapters(t, []runner.Adapter{rootRecorder{got: got}})
	if code, _, errs := scan("--local", "--root", link, "--engine", "rec"); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	if *got != want {
		t.Fatalf("Applies root = %q, want %q", *got, want)
	}
}
