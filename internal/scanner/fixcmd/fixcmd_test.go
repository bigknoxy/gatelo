package fixcmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

var pyRepo = map[string]string{"a.py": "import os\nx = 1\n", "b.py": "import os\ny = 2\n", "ok.py": "z = 3\n"}

func ruffDeps(t *testing.T) (Deps, *recExec) {
	x := &recExec{}
	exe := fakeRuffScript(t)
	return Deps{Exec: x, RuffExe: func(context.Context) (string, error) { return exe, nil }}, x
}

func TestFakeFixerAccepted(t *testing.T) {
	repo := newRepo(t, pyRepo)
	head := gitIn(t, repo, "rev-parse", "HEAD")
	tmpRoot := t.TempDir()
	sarifPath := writeSARIF(t, repo, fakeScan)
	d, x := ruffDeps(t)
	d.TempDir = tmpRoot
	o := runFix(t, repo, sarifPath, "ruff", d)
	if o.code != 0 || len(o.out.Classes) != 1 {
		t.Fatalf("%d %s %+v", o.code, o.err, o.out)
	}
	c := o.out.Classes[0]
	if c.Status != StatusAccepted || len(c.Keys) != 2 || len(c.Fixed) != 2 || c.Stats == nil || c.Stats.Files != 2 || c.Stats.Deleted != 2 || c.Stats.Added != 0 {
		t.Fatalf("%+v", c)
	}
	if c.Tests != "skipped: no fix.test_command" {
		t.Fatalf("tests %q", c.Tests)
	}
	patch, err := os.ReadFile(c.Patch)
	if err != nil || !strings.Contains(string(patch), "-import os") || !strings.Contains(string(patch), "a/a.py") {
		t.Fatalf("patch: %v %s", err, patch)
	}
	// The fixer only saw the target rules and files, with the pinned flags.
	found := false
	for _, cmd := range x.nonGit() {
		a := strings.Join(cmd.Argv, " ")
		if strings.Contains(a, "check --fix") && strings.Contains(a, "--select F401 -- ./a.py ./b.py") && !strings.Contains(a, "ok.py") && !strings.Contains(a, "unsafe") {
			found = true
		}
	}
	if !found {
		t.Fatalf("fixer argv: %+v", x.nonGit())
	}
	// Source repo untouched; no worktree or temp dir left; the patch applies.
	if got := gitIn(t, repo, "rev-parse", "HEAD"); got != head {
		t.Fatal("HEAD moved")
	}
	if gitIn(t, repo, "status", "--porcelain") != "" {
		t.Fatal("source tree changed")
	}
	if n := worktreeCount(t, repo); n != 1 {
		t.Fatalf("%d worktrees", n)
	}
	if strings.TrimSpace(gitIn(t, repo, "branch", "--list")) != "* main" {
		t.Fatal("branches changed")
	}
	noLeftoverTemp(t, tmpRoot)
	gitIn(t, repo, "apply", "--check", c.Patch)
	// The result file matches stdout.
	if _, err := os.Stat(filepath.Join(o.dir, "fix.json")); err != nil {
		t.Fatal(err)
	}
}

func TestSubdirRoot(t *testing.T) {
	repo := newRepo(t, map[string]string{"svc/a.py": "import os\n", "other.py": "import os\n"})
	sarifPath := writeSARIF(t, filepath.Join(repo, "svc"), fakeScan)
	d, _ := ruffDeps(t)
	o := runFix(t, filepath.Join(repo, "svc"), sarifPath, "ruff", d)
	c := o.out.Classes[0]
	if o.code != 0 || c.Status != StatusAccepted || len(c.Files) != 1 || c.Files[0] != "svc/a.py" {
		t.Fatalf("%d %s %+v", o.code, o.err, c)
	}
}

// guardClass wraps ruffClass and lets a test change what the fixer writes.
type guardClass struct {
	ruffClass
	fix func(dir string) error
}

func (g guardClass) Fix(ctx context.Context, env Env, dir string, t Target) error {
	if err := g.ruffClass.Fix(ctx, env, dir, t); err != nil {
		return err
	}
	return g.fix(dir)
}

func put(dir, rel, body string) error {
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(body), 0o644)
}

func TestPathGuardRejects(t *testing.T) {
	cases := map[string]func(dir string) error{
		"ci file":          func(d string) error { return put(d, ".github/workflows/x.yml", "on: push\n") },
		"engines.lock":     func(d string) error { return put(d, "engines.lock", "x") },
		"gatelo config":    func(d string) error { return put(d, "gatelo.yml", "version: 1\n") },
		"pipeline":         func(d string) error { return put(d, "azure-pipelines.yml", "x") },
		"non target py":    func(d string) error { return put(d, "ok.py", "z = 4\n") },
		"new file":         func(d string) error { return put(d, "new.py", "q = 1\n") },
		"symlink":          func(d string) error { return os.Symlink("a.py", filepath.Join(d, "link.py")) },
		"deleted target":   func(d string) error { return os.Remove(filepath.Join(d, "ok.py")) },
		"binary":           func(d string) error { return os.WriteFile(filepath.Join(d, "a.py"), []byte("\x00\x01\x02"), 0o644) },
		"mode change":      func(d string) error { return os.Chmod(filepath.Join(d, "a.py"), 0o755) },
		"modified lock":    func(d string) error { return put(d, "package-lock.json", "{}") },
		"nested workflows": func(d string) error { return put(d, "sub/.github/workflows/y.yaml", "x") },
	}
	for name, fix := range cases {
		t.Run(name, func(t *testing.T) {
			repo := newRepo(t, map[string]string{"a.py": "import os\n", "ok.py": "z = 3\n", "engines.lock": "{}"})
			tmpRoot := t.TempDir()
			sarifPath := writeSARIF(t, repo, fakeScan)
			d, _ := ruffDeps(t)
			d.TempDir = tmpRoot
			d.Classes = []Class{guardClass{fix: fix}}
			o := runFix(t, repo, sarifPath, "ruff", d)
			c := o.out.Classes[0]
			if o.code != 0 || c.Status != StatusRejected || !strings.Contains(c.Reason, "path guard") || c.Patch != "" {
				t.Fatalf("%d %s %+v", o.code, o.err, c)
			}
			if worktreeCount(t, repo) != 1 {
				t.Fatal("worktree left")
			}
			noLeftoverTemp(t, tmpRoot)
		})
	}
}

func TestLimits(t *testing.T) {
	repo := newRepo(t, pyRepo)
	sarifPath := writeSARIF(t, repo, fakeScan)
	for name, tc := range map[string]struct{ yml, want string }{
		"files": {"version: 1\nfix:\n  max_files: 1\n", "fix.max_files"},
		"lines": {"version: 1\nfix:\n  max_lines: 1\n", "fix.max_lines"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "limits.yml")
			os.WriteFile(cfg, []byte(tc.yml), 0o644)
			d, _ := ruffDeps(t)
			o := runFix(t, repo, sarifPath, "ruff", d, "--config", cfg)
			c := o.out.Classes[0]
			if c.Status != StatusRejected || !strings.Contains(c.Reason, tc.want) || c.Patch != "" {
				t.Fatalf("%s %+v", o.err, c)
			}
		})
	}
}

func TestLimitsAtBoundaryAccepted(t *testing.T) {
	repo := newRepo(t, pyRepo)
	sarifPath := writeSARIF(t, repo, fakeScan)
	cfg := filepath.Join(t.TempDir(), "l.yml")
	os.WriteFile(cfg, []byte("version: 1\nfix:\n  max_files: 2\n  max_lines: 2\n"), 0o644)
	d, _ := ruffDeps(t)
	if c := runFix(t, repo, sarifPath, "ruff", d, "--config", cfg).out.Classes[0]; c.Status != StatusAccepted {
		t.Fatalf("%+v", c)
	}
}

func TestVerifyTargetRemains(t *testing.T) {
	repo := newRepo(t, map[string]string{"a.py": "import os\nx = 1\n"})
	sarifPath := writeSARIF(t, repo, fakeScan)
	d, _ := ruffDeps(t)
	// A fixer that edits the file but leaves the finding.
	d.Classes = []Class{guardClass{fix: func(dir string) error {
		return os.WriteFile(filepath.Join(dir, "a.py"), []byte("import os\nx = 2\n"), 0o644)
	}}}
	c := runFix(t, repo, sarifPath, "ruff", d).out.Classes[0]
	if c.Status != StatusRejected || !strings.Contains(c.Reason, "remain") {
		t.Fatalf("%+v", c)
	}
}

func TestVerifyNewFindingRejects(t *testing.T) {
	repo := newRepo(t, map[string]string{"a.py": "import os\nx = 1\n"})
	sarifPath := writeSARIF(t, repo, fakeScan)
	d, _ := ruffDeps(t)
	d.Classes = []Class{guardClass{fix: func(dir string) error {
		b, _ := os.ReadFile(filepath.Join(dir, "a.py"))
		return os.WriteFile(filepath.Join(dir, "a.py"), append(b, "NEWBAD = 1\n"...), 0o644)
	}}}
	c := runFix(t, repo, sarifPath, "ruff", d).out.Classes[0]
	if c.Status != StatusRejected || !strings.Contains(c.Reason, "new finding") || len(c.NewKeys) != 1 || c.Patch != "" {
		t.Fatalf("%+v", c)
	}
}

func TestStaleSARIFRejects(t *testing.T) {
	repo := newRepo(t, map[string]string{"a.py": "x = 1\n"})
	stale := []model.Finding{{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: "a.py", StartLine: 1}, LineHash: "gone", Message: "m", Severity: model.SeverityMinor}}
	sarifPath := writeSARIF(t, repo, fakeScan, stale...)
	d, _ := ruffDeps(t)
	c := runFix(t, repo, sarifPath, "ruff", d).out.Classes[0]
	if c.Status != StatusRejected || !strings.Contains(c.Reason, "not present at HEAD") {
		t.Fatalf("%+v", c)
	}
}

func TestNoChangeRejects(t *testing.T) {
	skipWithoutShebang(t)
	repo := newRepo(t, map[string]string{"a.py": "import os\n"})
	sarifPath := writeSARIF(t, repo, fakeScan)
	exe := filepath.Join(t.TempDir(), "noop")
	os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	d := Deps{RuffExe: func(context.Context) (string, error) { return exe, nil }}
	c := runFix(t, repo, sarifPath, "ruff", d).out.Classes[0]
	if c.Status != StatusRejected || !strings.Contains(c.Reason, "changed nothing") {
		t.Fatalf("%+v", c)
	}
}

func TestFixerFailureRejects(t *testing.T) {
	skipWithoutShebang(t)
	repo := newRepo(t, map[string]string{"a.py": "import os\n"})
	sarifPath := writeSARIF(t, repo, fakeScan)
	exe := filepath.Join(t.TempDir(), "bad")
	os.WriteFile(exe, []byte("#!/bin/sh\nexit 3\n"), 0o755)
	d := Deps{RuffExe: func(context.Context) (string, error) { return exe, nil }}
	c := runFix(t, repo, sarifPath, "ruff", d).out.Classes[0]
	if c.Status != StatusRejected || !strings.Contains(c.Reason, "exited 3") {
		t.Fatalf("%+v", c)
	}
}

func TestTestCommand(t *testing.T) {
	repo := newRepo(t, map[string]string{"a.py": "import os\n"})
	sarifPath := writeSARIF(t, repo, fakeScan)
	for name, tc := range map[string]struct {
		argv, status, want string
	}{
		"pass":    {`["sh", "-c", "test -f a.py"]`, StatusAccepted, "passed"},
		"fail":    {`["sh", "-c", "exit 4"]`, StatusRejected, "exited 4"},
		"timeout": {`["sleep", "5"]`, StatusRejected, "did not complete"},
		"missing": {`["definitely-not-a-command-xyz"]`, StatusRejected, "did not complete"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "c.yml")
			yml := "version: 1\nfix:\n  test_command: " + tc.argv + "\n"
			if name == "timeout" {
				yml += "  test_timeout: 300ms\n"
			}
			os.WriteFile(cfg, []byte(yml), 0o644)
			d, _ := ruffDeps(t)
			c := runFix(t, repo, sarifPath, "ruff", d, "--config", cfg).out.Classes[0]
			if c.Status != tc.status || !strings.Contains(c.Reason+c.Tests, tc.want) || (tc.status == StatusRejected && c.Patch != "") {
				t.Fatalf("%+v", c)
			}
		})
	}
}

func TestTestCommandRunsInWorktreeNotSource(t *testing.T) {
	repo := newRepo(t, map[string]string{"a.py": "import os\n"})
	sarifPath := writeSARIF(t, repo, fakeScan)
	cfg := filepath.Join(t.TempDir(), "c.yml")
	// The fixed file must already be changed where the test runs.
	os.WriteFile(cfg, []byte(`version: 1
fix:
  test_command: ["sh", "-c", "! grep -q 'import os' a.py"]
`), 0o644)
	d, _ := ruffDeps(t)
	c := runFix(t, repo, sarifPath, "ruff", d, "--config", cfg).out.Classes[0]
	if c.Status != StatusAccepted {
		t.Fatalf("%+v", c)
	}
}

func TestEnvScrubbed(t *testing.T) {
	repo := newRepo(t, map[string]string{"a.py": "import os\n"})
	sarifPath := writeSARIF(t, repo, fakeScan)
	cfg := filepath.Join(t.TempDir(), "c.yml")
	os.WriteFile(cfg, []byte("version: 1\nfix:\n  test_command: [\"true\"]\n"), 0o644)
	d, x := ruffDeps(t)
	d.Environ = func() []string {
		return []string{"PATH=" + os.Getenv("PATH"), "HOME=/h", "GITHUB_TOKEN=ghs_secret", "SYSTEM_ACCESSTOKEN=ado_secret",
			"MY_API_KEY=k", "DB_SECRET=s", "AWS_SECRET_ACCESS_KEY=a", "RANDOM_VAR=r", "DEPLOY_PASSWORD=p"}
	}
	if c := runFix(t, repo, sarifPath, "ruff", d, "--config", cfg).out.Classes[0]; c.Status != StatusAccepted {
		t.Fatalf("%+v", c)
	}
	if len(x.cmds) < 5 {
		t.Fatalf("only %d commands", len(x.cmds))
	}
	for _, c := range x.cmds {
		for _, kv := range c.Env {
			for _, bad := range []string{"TOKEN", "ACCESSTOKEN", "_KEY", "SECRET", "RANDOM_VAR", "PASSWORD", "ghs_", "ado_"} {
				if strings.Contains(kv, bad) {
					t.Fatalf("%v leaks %q", c.Argv[:2], kv)
				}
			}
		}
	}
}

func TestScrubEnvUnit(t *testing.T) {
	got := ScrubEnv([]string{"PATH=/bin", "GITHUB_TOKEN=x", "HTTPS_PROXY=p", "FOO=bar", "NPM_TOKEN=n", "X_KEY=1", "PATH=/dup"}, "A=b")
	joined := strings.Join(got, " ")
	for _, bad := range []string{"GITHUB_TOKEN", "NPM_TOKEN", "X_KEY", "FOO", "/dup"} {
		if strings.Contains(joined, bad) {
			t.Errorf("kept %s: %v", bad, got)
		}
	}
	for _, want := range []string{"PATH=/bin", "HTTPS_PROXY=p", "CI=1", "A=b"} {
		if !strings.Contains(joined, want) {
			t.Errorf("lost %s: %v", want, got)
		}
	}
}

func TestWorktreeRemovedOnError(t *testing.T) {
	repo := newRepo(t, pyRepo)
	tmpRoot := t.TempDir()
	sarifPath := writeSARIF(t, repo, fakeScan)
	d, _ := ruffDeps(t)
	d.TempDir = tmpRoot
	calls := 0
	d.Scan = func(ctx context.Context, e []string, root string) ([]model.Finding, error) {
		calls++
		if calls > 1 {
			return nil, errors.New("engine blew up")
		}
		return fakeScan(ctx, e, root)
	}
	o := runFix(t, repo, sarifPath, "ruff", d)
	if o.code != 2 || o.out.Classes[0].Status != StatusError || !strings.Contains(o.out.Classes[0].Reason, "re-scanning") {
		t.Fatalf("%d %+v", o.code, o.out)
	}
	if worktreeCount(t, repo) != 1 {
		t.Fatal("worktree registered")
	}
	noLeftoverTemp(t, tmpRoot)
	// Same when the fixer itself cannot be located.
	d2 := Deps{TempDir: tmpRoot, RuffExe: func(context.Context) (string, error) { return "", errors.New("no ruff") }}
	if o := runFix(t, repo, sarifPath, "ruff", d2); o.out.Classes[0].Status != StatusRejected {
		t.Fatalf("%+v", o.out)
	}
	if worktreeCount(t, repo) != 1 {
		t.Fatal("worktree registered after fixer error")
	}
	noLeftoverTemp(t, tmpRoot)
}

func TestDryRun(t *testing.T) {
	repo := newRepo(t, pyRepo)
	sarifPath := writeSARIF(t, repo, fakeScan)
	d, x := ruffDeps(t)
	o := runFix(t, repo, sarifPath, "ruff,npm-audit", d, "--dry-run")
	if o.code != 0 || len(o.out.Classes) != 2 || !o.out.DryRun {
		t.Fatalf("%d %s %+v", o.code, o.err, o.out)
	}
	if c := o.out.Classes[0]; c.Status != StatusPlanned || len(c.Keys) != 2 {
		t.Fatalf("%+v", c)
	}
	if c := o.out.Classes[1]; c.Status != StatusSkipped {
		t.Fatalf("%+v", c)
	}
	if len(x.cmds) != 0 {
		t.Fatalf("dry run executed %v", x.cmds)
	}
}

func TestRefusals(t *testing.T) {
	repo := newRepo(t, pyRepo)
	sarifPath := writeSARIF(t, repo, fakeScan)
	for _, env := range []map[string]string{{"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_EVENT_NAME": "pull_request_target"}, {"BUILD_REASON": "PullRequest"}} {
		d, x := ruffDeps(t)
		d.Getenv = func(k string) string { return env[k] }
		if o := runFix(t, repo, sarifPath, "ruff", d, "--dry-run"); o.code != 2 || !strings.Contains(o.err, "pull request") || len(x.cmds) != 0 {
			t.Fatalf("%v: %d %s", env, o.code, o.err)
		}
	}
	d, _ := ruffDeps(t)
	for name, args := range map[string][]string{
		"unknown class": {"--classes", "eslint"},
		"no sarif":      {"--sarif", filepath.Join(t.TempDir(), "missing.sarif")},
	} {
		a := append([]string{"--sarif", sarifPath, "--classes", "ruff", "--root", repo}, args...)
		var so, se strings.Builder
		if code := RunWith(a, &so, &se, d); code != 2 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := RunWith(nil, &strings.Builder{}, &strings.Builder{}, d); code != 2 {
		t.Error("no args")
	}
	// A class outside fix.classes is refused.
	cfg := filepath.Join(t.TempDir(), "c.yml")
	os.WriteFile(cfg, []byte("version: 1\nfix:\n  classes: [npm-audit]\n"), 0o644)
	if o := runFix(t, repo, sarifPath, "ruff", d, "--config", cfg); o.code != 2 || !strings.Contains(o.err, "fix.classes") {
		t.Fatalf("%d %s", o.code, o.err)
	}
}

func TestNotAGitRepo(t *testing.T) {
	repo := newRepo(t, pyRepo)
	sarifPath := writeSARIF(t, repo, fakeScan)
	d, _ := ruffDeps(t)
	if o := runFix(t, t.TempDir(), sarifPath, "ruff", d); o.code != 2 || !strings.Contains(o.err, "git") {
		t.Fatalf("%d %s", o.code, o.err)
	}
}
