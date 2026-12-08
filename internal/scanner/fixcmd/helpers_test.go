package fixcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, b)
	}
	return string(b)
}

// newRepo creates a committed repo in a temp dir.
func newRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "init", "-q", "-b", "main")
	// The code under test runs git with the machine's own configuration. On
	// Windows that usually converts line endings to CRLF on checkout, so a
	// worktree would not hold the bytes that were committed.
	gitIn(t, dir, "config", "core.autocrlf", "false")
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "init")
	return dir
}

// fakeScan reports an F401 finding for each .py file with an "import os" line.
func fakeScan(ctx context.Context, engines []string, root string) ([]model.Finding, error) {
	var out []model.Finding
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".py") {
			return nil
		}
		b, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		for i, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSuffix(l, "\r")
			if l == "import os" {
				out = append(out, model.Finding{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: filepath.ToSlash(rel), StartLine: i + 1},
					LineHash: "h-os", Message: "unused", Severity: model.SeverityMinor})
			}
			if strings.Contains(l, "NEWBAD") {
				out = append(out, model.Finding{EngineID: "ruff", EngineRuleID: "E999", Location: model.Location{Path: filepath.ToSlash(rel), StartLine: i + 1},
					LineHash: "h-new", Message: "new", Severity: model.SeverityMinor})
			}
		}
		return nil
	})
	return out, err
}

// skipWithoutShebang skips a test whose fake tool is a #!/bin/sh script, which
// Windows cannot execute directly. Only the fake fixer is out of reach there:
// the checks that read the fixer's result run on every platform.
func skipWithoutShebang(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a #!/bin/sh executable")
	}
}

// fakeRuffScript removes "import os" lines from the files after "--".
func fakeRuffScript(t *testing.T) string {
	t.Helper()
	skipWithoutShebang(t)
	p := filepath.Join(t.TempDir(), "ruff")
	body := `#!/bin/sh
echo "$@" > "$0.args"
seen=0
for a in "$@"; do
  if [ "$seen" = 1 ]; then
    grep -v '^import os$' "$a" > "$a.tmp"; mv "$a.tmp" "$a"
  fi
  [ "$a" = "--" ] && seen=1
done
exit 0
`
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeSARIF(t *testing.T, root string, scan ScanFunc, extra ...model.Finding) string {
	t.Helper()
	fs, err := scan(context.Background(), []string{"ruff"}, root)
	if err != nil {
		t.Fatal(err)
	}
	fs = append(fs, extra...)
	var b bytes.Buffer
	if err := sarif.WriteRun(&b, sarif.Tool{Name: "gatelo"}, fs, nil, map[string]sarif.EngineRun{"ruff": {Version: "x", Complete: true}}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "gatelo.sarif")
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// recExec records every command and delegates to the real Exec.
type recExec struct {
	mu   sync.Mutex
	cmds []Cmd
}

func (r *recExec) Run(ctx context.Context, c Cmd) (ExecResult, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, c)
	r.mu.Unlock()
	return OSExec{}.Run(ctx, c)
}

func (r *recExec) nonGit() []Cmd {
	var out []Cmd
	for _, c := range r.cmds {
		if c.Argv[0] != "git" {
			out = append(out, c)
		}
	}
	return out
}

type outcome struct {
	code int
	out  Output
	err  string
	dir  string // patch dir
}

func runFix(t *testing.T, repo, sarifPath, classes string, d Deps, extra ...string) outcome {
	t.Helper()
	outDir := t.TempDir()
	if d.Exec == nil {
		d.Exec = &recExec{}
	}
	if d.Scan == nil {
		d.Scan = fakeScan
	}
	if d.Getenv == nil {
		d.Getenv = func(string) string { return "" }
	}
	if d.Environ == nil {
		d.Environ = func() []string { return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")} }
	}
	args := append([]string{"--sarif", sarifPath, "--classes", classes, "--root", repo, "--out", filepath.Join(outDir, "fix.json")}, extra...)
	var so, se bytes.Buffer
	code := RunWith(args, &so, &se, d)
	o := outcome{code: code, err: se.String(), dir: outDir}
	if so.Len() > 0 {
		if err := json.Unmarshal(so.Bytes(), &o.out); err != nil {
			t.Fatalf("bad JSON: %v\n%s", err, so.String())
		}
	}
	return o
}

func worktreeCount(t *testing.T, repo string) int {
	return len(strings.Split(strings.TrimSpace(gitIn(t, repo, "worktree", "list")), "\n"))
}

// noLeftoverTemp fails if the private temp root given to the run under test
// holds anything after it finished.
func noLeftoverTemp(t *testing.T, root string) {
	t.Helper()
	left, _ := os.ReadDir(root)
	if len(left) > 0 {
		t.Fatalf("temp dirs left behind in %s: %v", root, left)
	}
}
