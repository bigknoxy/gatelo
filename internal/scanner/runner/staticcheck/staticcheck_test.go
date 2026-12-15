package staticcheck

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/golang"
)

const spike = "../golang/testdata/spike"

func TestArgv(t *testing.T) {
	got := Adapter{}.Argv("/x/staticcheck", "/repo", "/tmp/o.sarif")
	want := []string{"/x/staticcheck", "-f", "sarif", "-tests=true", "-show-ignored",
		"-checks", "all,-ST1000,-ST1003,-ST1016,-ST1020,-ST1021,-ST1022,-ST1023", "./..."}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if (Adapter{}).Stdout() != runner.StdoutIsSARIF {
		t.Fatal("stdout mode")
	}
	if (Adapter{}).Name() != "staticcheck" {
		t.Fatal("name")
	}
}

func TestSucceeded(t *testing.T) {
	// Spike: exit 0 for clean, findings and compile errors under -f sarif.
	for code, want := range map[int]bool{0: true, 1: false, 2: false, 3: false, -1: false} {
		if got := (Adapter{}).Succeeded(code); got != want {
			t.Errorf("Succeeded(%d) = %v", code, got)
		}
	}
}

func TestValidate(t *testing.T) {
	const hint = "dependencies not available offline"
	cases := []struct {
		name string
		f    []model.Finding
		want string // "" = ok
	}{
		{"none", nil, ""},
		{"normal", []model.Finding{{EngineRuleID: "SA4017", Location: model.Location{Path: "m.go"}, Message: "x"}}, ""},
		{"syntax error", []model.Finding{{EngineRuleID: "compile", Location: model.Location{Path: "m.go"},
			Message: "# example.com/m\n./m.go:3:11: syntax error: unexpected {, expected )"}},
			"staticcheck could not load m.go: # example.com/m"},
		{"test file", []model.Finding{{EngineRuleID: "compile", Location: model.Location{Path: "pkg/a_test.go"}, Message: "boom"}},
			"staticcheck could not load pkg/a_test.go: boom"},
		{"missing dep", []model.Finding{{EngineRuleID: "compile", Location: model.Location{Path: "m.go"},
			Message: "missing go.sum entry for module providing package example.org/ext (imported by example.com/m); to add:\n\tgo get example.com/m"}},
			"staticcheck could not load m.go: " + hint},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Adapter{}.Validate(runner.Validation{Findings: c.f})
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if c.name == "missing dep" && strings.Contains(err.Error(), "go.sum") {
				t.Fatalf("hint did not replace the message: %v", err)
			}
		})
	}
}

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// fixture copies a spike fixture tree into a new dir, stripping ".txt".
func fixture(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join(spike, "fixtures", name)
	root := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		write(t, root, map[string]string{strings.TrimSuffix(e.Name(), ".txt"): string(data)})
	}
	return root
}

func fakeEngine(t *testing.T, stdoutFile string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	abs, err := filepath.Abs(stdoutFile)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "staticcheck")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n/bin/cat '"+abs+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return exe
}

func runtimes(t *testing.T) map[string]string {
	restore := golang.SetGoListRunnerForTesting(func(_ context.Context, root, _ string, _ []string) ([]byte, error) {
		inv, err := golang.Scan(root, nil)
		if err != nil {
			return nil, err
		}
		groups := map[string][]string{}
		for _, f := range inv.Analysed {
			dir := filepath.Join(root, filepath.Dir(filepath.FromSlash(f)))
			groups[dir] = append(groups[dir], filepath.Base(f))
		}
		var out []byte
		for dir, files := range groups {
			b, _ := json.Marshal(map[string]any{"Dir": dir, "GoFiles": files})
			out = append(out, b...)
			out = append(out, '\n')
		}
		return out, nil
	})
	t.Cleanup(restore)
	rt := t.TempDir()
	write(t, rt, map[string]string{"go/VERSION": "go1.27.5\n"})
	if err := os.MkdirAll(filepath.Join(rt, "go", "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"go": rt}
}

func TestGoldenSpikeSARIF(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	cases := []struct {
		name   string
		status runner.Status
		reason string
		rules  []string
	}{
		{"finding", runner.StatusOK, "", []string{"ST1000", "SA4000", "SA4017"}},
		{"clean", runner.StatusOK, "", nil},
		{"lintignore", runner.StatusOK, "", []string{"ST1000", "SA4017"}},
		// A syntax error is reported with no file uri, which the SARIF import
		// refuses before Validate runs: still a failed run, with a vaguer reason.
		{"syntaxerr", runner.StatusFailed, "SARIF output", nil},
		{"missingdep", runner.StatusFailed, "dependencies not available offline", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := fixture(t, c.name)
			exe := fakeEngine(t, filepath.Join(spike, "staticcheck", c.name, "stdout.sarif"))
			r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{Runtimes: runtimes(t)})
			if r.Status != c.status || !strings.Contains(r.Reason, c.reason) {
				t.Fatalf("%+v", r)
			}
			if c.status != runner.StatusOK {
				return
			}
			var got []string
			for _, f := range r.Findings {
				got = append(got, f.EngineRuleID)
				if f.Suppressed != nil {
					t.Errorf("%s still suppressed: %+v", f.EngineRuleID, f.Suppressed)
				}
				if f.Location.Path != "m.go" {
					t.Errorf("path %q", f.Location.Path)
				}
			}
			slices.Sort(got)
			want := slices.Clone(c.rules)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("rules %v, want %v", got, want)
			}
			if !r.Coverage.Known || !slices.Equal(r.Coverage.Analysed, []string{"m.go"}) || r.Partial {
				t.Fatalf("coverage %+v partial=%v", r.Coverage, r.Partial)
			}
		})
	}
}

func TestPrepareEnvCoverage(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.27\n", "a.go": "package m\n", "testdata/x.go": "package x\n"})
	dir := t.TempDir()
	a := Adapter{}
	if _, err := a.Prepare(root, dir); err != nil {
		t.Fatal(err)
	}
	rts := runtimes(t)
	env, err := a.Env(runner.EnvInput{Dir: dir, Runtimes: rts})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GOPROXY=off", "GOFLAGS=-mod=readonly", "GOROOT=" + filepath.Join(rts["go"], "go"),
		"GOMODCACHE=" + filepath.Join(dir, "gopath", "pkg", "mod")} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %s", want)
		}
	}
	cov, err := a.Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !cov.Known || !slices.Equal(cov.Analysed, []string{"a.go"}) || len(cov.Skipped) != 1 {
		t.Fatalf("%+v", cov)
	}
	// Skipped files make the run partial.
	exe := fakeEngine(t, filepath.Join(spike, "staticcheck", "clean", "stdout.sarif"))
	r := runner.Run(context.Background(), a, exe, root, runner.Options{Runtimes: rts})
	if r.Status != runner.StatusOK || !r.Partial {
		t.Fatalf("%+v", r)
	}
}

func TestPreflightDisagreementFailsBeforeEngine(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.27\n", "a.go": "package m\n"})
	rts := runtimes(t)
	restore := golang.SetGoListRunnerForTesting(func(_ context.Context, root, _ string, _ []string) ([]byte, error) {
		b, _ := json.Marshal(map[string]any{"Dir": root, "GoFiles": []string{}})
		return b, nil
	})
	t.Cleanup(restore)
	marker := filepath.Join(t.TempDir(), "launched")
	exe := filepath.Join(t.TempDir(), "staticcheck")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{Runtimes: rts})
	if r.Status != runner.StatusFailed || !strings.Contains(r.Reason, "not listed") {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("engine launched despite go list disagreement: %v", err)
	}
}

func TestPrepareFails(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.27\n", "go.work": "go 1.27\n", "a.go": "package m\n"})
	if _, err := (Adapter{}).Prepare(root, t.TempDir()); err == nil || !strings.Contains(err.Error(), "go.work") {
		t.Fatalf("%v", err)
	}
	// An invalid cache fails the run before the engine starts.
	t.Setenv("GATELO_GOMODCACHE", "relative/dir")
	root = t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.27\n", "a.go": "package m\n"})
	exe := fakeEngine(t, filepath.Join(spike, "staticcheck", "clean", "stdout.sarif"))
	r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{Runtimes: runtimes(t)})
	if r.Status != runner.StatusFailed || !strings.Contains(r.Reason, "GATELO_GOMODCACHE") {
		t.Fatalf("%+v", r)
	}
}

func TestApplies(t *testing.T) {
	root := t.TempDir()
	if ok, _, err := (Adapter{}).Applies(root); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	write(t, root, map[string]string{"a/b.go": "package b\n"})
	if ok, _, err := (Adapter{}).Applies(root); !ok || err != nil {
		t.Fatalf("go file: %v %v", ok, err)
	}
}

func TestCheckStderrLineNoPackages(t *testing.T) {
	const line = `warning: "./..." matched no packages`
	for _, l := range []string{line, line + "\r", line + "\r\n", line + "\n"} {
		err := (Adapter{}).CheckStderrLine(l)
		if err == nil || err.Error() != "staticcheck matched no packages; no Go package was analysed" {
			t.Errorf("%q: %v", l, err)
		}
	}
	for _, l := range []string{"", "\r", "warning: something else", "-: undefined: x (compile)"} {
		if err := (Adapter{}).CheckStderrLine(l); err != nil {
			t.Errorf("%q: %v", l, err)
		}
	}
	if _, ok := any(Adapter{}).(runner.StderrChecker); !ok {
		t.Fatal("not a StderrChecker")
	}
}
