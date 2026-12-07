package ruff

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gatelo"
	"gatelo/internal/scanner/engines"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
)

func TestRuffArgv(t *testing.T) {
	got := Adapter{}.Argv("/x/ruff", "/repo", "/tmp/o.sarif")
	want := []string{"/x/ruff", "check", "--no-cache", "--exit-zero", "--isolated", "--ignore-noqa", "--no-respect-gitignore",
		"--config", "exclude = []", "--config", `include = ["*.py", "*.pyi"]`, "--output-format=sarif", "--output-file", "/tmp/o.sarif", "."}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if !(Adapter{}).Succeeded(0) || (Adapter{}).Succeeded(1) || (Adapter{}).Succeeded(2) {
		t.Fatal("exit codes")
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

func TestRuffApplies(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"empty", nil, false},
		{"other files", map[string]string{"a.go": "package a\n", "README": "#!/bin/sh\n", "s": "#!/bin/sh\n# python\n"}, false},
		{"py", map[string]string{"d/a.py": ""}, true},
		{"pyi", map[string]string{"a.pyi": ""}, true},
		{"notebook", map[string]string{"n.ipynb": "{}"}, true},
		{"upper case", map[string]string{"A.PY": ""}, true},
		{"mixed case notebook", map[string]string{"n.IpYnB": ""}, true},
		{"shebang", map[string]string{"bin/tool": "#!/usr/bin/env python3\nprint(1)\n"}, true},
		{"hidden directory", map[string]string{".venv/a.py": ""}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.files)
			ok, reason, err := Adapter{}.Applies(root)
			if err != nil || ok != c.want || (!ok && reason == "") {
				t.Fatalf("ok=%v reason=%q err=%v", ok, reason, err)
			}
		})
	}
}

func TestRuffAppliesIgnoresSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	write(t, outside, map[string]string{"a.py": ""})
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "dir")); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := (Adapter{}).Applies(root); ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestRuffCoverage(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"a.py": "", "pkg/b.pyi": "", "n.ipynb": "{}", "UP.PY": "", "bin/tool": "#!/usr/bin/python\n", "bin/sh": "#!/bin/sh\n", "pyproject.toml": "",
	})
	dir := t.TempDir()
	if w, err := (Adapter{}).Prepare(root, dir); err != nil || w != nil {
		t.Fatal(w, err)
	}
	cov, err := Adapter{}.Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(cov.Analysed)
	slices.SortFunc(cov.Skipped, func(a, b runner.SkippedFile) int { return strings.Compare(a.Path, b.Path) })
	wantSkipped := []runner.SkippedFile{{Path: "UP.PY", Reason: "extension"}, {Path: "bin/tool", Reason: "extension"}, {Path: "n.ipynb", Reason: "notebook"}}
	if !cov.Known || !slices.Equal(cov.Analysed, []string{"a.py", "pkg/b.pyi"}) || !slices.Equal(cov.Skipped, wantSkipped) {
		t.Fatalf("%+v", cov)
	}
}

func TestRuffStderrChecker(t *testing.T) {
	if err := (Adapter{}).CheckStderrLine("warning: Encountered error: Permission denied (os error 13)"); err == nil {
		t.Error("walk error accepted")
	}
	for _, line := range []string{"", "warning: No Python files found under the given path(s)"} {
		if err := (Adapter{}).CheckStderrLine(line); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
}

func fakeRuff(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	exe := filepath.Join(t.TempDir(), "ruff")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nwhile [ \"$1\" != --output-file ]; do shift; done\nout=$2\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return exe
}

func sarifWith(rule, uri string) string {
	return `printf '%s' '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ruff"}},"results":[{"ruleId":"` + rule + `","level":"error","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"},"region":{"startLine":1}}}]}]}]}' > "$out"`
}

func TestRuffRunWithFakeEngine(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		status runner.Status
		reason string
	}{
		{"finding", sarifWith("F401", "a.py"), runner.StatusOK, ""},
		{"walk error", "echo 'warning: Encountered error: Permission denied (os error 13)' >&2\n" + sarifWith("F401", "a.py"), runner.StatusFailed, "could not read part of the tree"},
		{"unreadable file", sarifWith("E902", "a.py"), runner.StatusFailed, "could not read a.py"},
		{"finding in a skipped file", sarifWith("F401", "n.ipynb"), runner.StatusFailed, "outside the analysed set"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{"a.py": "import os\n", "n.ipynb": "{}"})
			r := runner.Run(context.Background(), Adapter{}, fakeRuff(t, c.body), root, runner.Options{})
			if r.Status != c.status || !strings.Contains(r.Reason, c.reason) {
				t.Fatalf("%+v", r)
			}
			if c.status != runner.StatusOK {
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Severity != model.SeverityMajor || !r.Partial || !r.Coverage.Known {
				t.Fatalf("%+v", r)
			}
		})
	}
}

// TestRuffRealEngine runs the pinned Ruff. GATELO_RUFF_EXE may name an already
// extracted binary of the pinned version; otherwise it is downloaded.
func TestRuffRealEngine(t *testing.T) {
	if os.Getenv("GATELO_ENGINE_TESTS") != "1" {
		t.Skip("set GATELO_ENGINE_TESTS=1 to run the pinned Ruff")
	}
	lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	exe := os.Getenv("GATELO_RUFF_EXE")
	if exe == "" {
		m, err := engines.New(lock, engines.Options{CacheDir: filepath.Join(t.TempDir(), "cache")})
		if err != nil {
			t.Fatal(err)
		}
		if exe, err = m.Ensure(context.Background(), "ruff"); err != nil {
			t.Fatal(err)
		}
	}
	// t.TempDir is under a symlink on macOS; Ruff reports resolved paths.
	root := t.TempDir()
	write(t, root, map[string]string{
		"lint.py":    "import os\n",
		"syntax.py":  "def (:\n",
		"noqa.py":    "import sys  # noqa\n",
		"ruff.toml":  "lint.select = []\n",
		"nb.ipynb":   `{"cells":[{"cell_type":"code","source":["import os\n"],"metadata":{},"outputs":[],"execution_count":null}],"metadata":{},"nbformat":4,"nbformat_minor":5}`,
		"UPPER.PY":   "import os\n",
		".gitignore": "lint.py\n",
	})
	r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{Version: lock.Engine("ruff").Version})
	if r.Status != runner.StatusOK {
		t.Fatalf("status=%s reason=%s stderr=%s", r.Status, r.Reason, r.StderrTail)
	}
	rules := map[string][]string{}
	for _, f := range r.Findings {
		t.Logf("%s %s:%d %s %q", f.EngineRuleID, f.Location.Path, f.Location.StartLine, f.Severity, f.Message)
		rules[f.Location.Path] = append(rules[f.Location.Path], f.EngineRuleID)
	}
	if !slices.Equal(rules["lint.py"], []string{"F401"}) || !slices.Equal(rules["noqa.py"], []string{"F401"}) || len(rules["syntax.py"]) == 0 || len(rules) != 3 {
		t.Errorf("findings by file %v", rules)
	}
	wantSkipped := []runner.SkippedFile{{Path: "UPPER.PY", Reason: "extension"}, {Path: "nb.ipynb", Reason: "notebook"}}
	if !slices.Equal(r.Coverage.Analysed, []string{"lint.py", "noqa.py", "syntax.py"}) || !slices.Equal(r.Coverage.Skipped, wantSkipped) || !r.Partial {
		t.Errorf("coverage %+v", r.Coverage)
	}
	if _, err := os.Stat(filepath.Join(root, ".ruff_cache")); !os.IsNotExist(err) {
		t.Errorf("ruff wrote a cache into the tree: %v", err)
	}
}
