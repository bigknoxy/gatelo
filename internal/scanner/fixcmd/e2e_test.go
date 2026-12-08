package fixcmd

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

// Real ruff, real worktree. Skipped when ruff is not installed. Uses the
// binary on PATH as the pinned one (the provision step is injected).
func TestE2ERealRuff(t *testing.T) {
	exe, err := exec.LookPath("ruff")
	if err != nil {
		t.Skip("ruff not installed")
	}
	repo := newRepo(t, map[string]string{"a.py": "import os\nx = 1\n", "ok.py": "y = 2\n"})
	scan := func(ctx context.Context, _ []string, root string) ([]model.Finding, error) {
		var so, se bytes.Buffer
		res, err := OSExec{}.Run(ctx, Cmd{Dir: root, Argv: []string{exe, "check", "--isolated", "--no-cache", "--exit-zero", "--output-format", "json", "--select", "F401", "."}, Env: os.Environ(), Timeout: 60e9})
		_ = so
		_ = se
		if err != nil {
			return nil, err
		}
		var out []model.Finding
		if strings.Contains(res.Stdout, `"F401"`) {
			out = append(out, model.Finding{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: "a.py", StartLine: 1}, LineHash: "real", Message: "unused", Severity: model.SeverityMinor})
		}
		return out, nil
	}
	sarifPath := writeSARIF(t, repo, scan)
	d := Deps{Scan: scan, RuffExe: func(context.Context) (string, error) { return exe, nil }}
	c := runFix(t, repo, sarifPath, "ruff", d).out.Classes[0]
	if c.Status != StatusAccepted || len(c.Files) != 1 {
		t.Fatalf("%+v", c)
	}
	gitIn(t, repo, "apply", "--check", c.Patch)
}

// Real npm against the registry. Needs GATELO_E2E_NETWORK=1.
func TestE2ENpmAudit(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil || os.Getenv("GATELO_E2E_NETWORK") != "1" {
		t.Skip("needs npm and GATELO_E2E_NETWORK=1")
	}
	_ = npm
	repo := newRepo(t, map[string]string{
		"package.json": `{"name":"fx","version":"1.0.0","dependencies":{"minimist":"^1.2.0"}}` + "\n",
	})
	// Build a lockfile pinned to a vulnerable minimist, then commit it.
	run := func(args ...string) {
		cmd := exec.Command("npm", args...)
		cmd.Dir = repo
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("npm %v: %v\n%s", args, err, b)
		}
	}
	run("install", "minimist@1.2.0", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund")
	gitIn(t, repo, "add", "-A")
	gitIn(t, repo, "commit", "-q", "-m", "lock")
	f := model.Finding{EngineID: "npm-audit", EngineRuleID: "GHSA-xvch-5gv4-984h", Location: model.Location{Path: "package-lock.json", Logical: "minimist@1.2.0"}, Message: "pp", Severity: model.SeverityMajor}
	var b bytes.Buffer
	if err := sarif.WriteRun(&b, sarif.Tool{Name: "gatelo"}, []model.Finding{f}, nil, nil); err != nil {
		t.Fatal(err)
	}
	sp := filepath.Join(t.TempDir(), "g.sarif")
	os.WriteFile(sp, b.Bytes(), 0o644)
	c := runFix(t, repo, sp, "npm-audit", Deps{Environ: os.Environ}).out.Classes[0]
	if c.Status != StatusAccepted {
		t.Fatalf("%+v", c)
	}
	t.Logf("npm result: %+v", c)
	if c.Status == StatusAccepted && !strings.Contains(readFile(t, c.Patch), "package-lock.json") {
		t.Fatal("patch lacks lock")
	}
}

func readFile(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
