package fixcmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

func TestProtectedPath(t *testing.T) {
	for _, p := range []string{".github/workflows/a.yml", ".github/CODEOWNERS", "azure-pipelines.yml", "ci/azure-pipelines-x.yml",
		"gatelo.yml", "gatelo.yaml", "engines.lock", "sub/engines.lock", "docker-compose.yml", "x/.gitlab-ci.yml", "Jenkinsfile", ".azuredevops/p.yml", "custom/gatelo.yml"} {
		if !protectedPath(p) {
			t.Errorf("%s not protected", p)
		}
	}
	if !protectedPath("conf/ours.cfg", "conf/ours.cfg") {
		t.Error("extra")
	}
	for _, p := range []string{"a.py", "pkg/package.json", "package-lock.json", "src/gatelo_x.py"} {
		if protectedPath(p) {
			t.Errorf("%s protected", p)
		}
	}
}

func TestRuffSelect(t *testing.T) {
	fs := []model.Finding{
		{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: "a.py"}, LineHash: "1"},
		{EngineID: "ruff", EngineRuleID: "E501", Location: model.Location{Path: "pkg/b.pyi"}, LineHash: "2"},
		{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: "../evil.py"}},
		{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: "/abs.py"}},
		{EngineID: "ruff", EngineRuleID: "F401; rm", Location: model.Location{Path: "c.py"}},
		{EngineID: "ruff", EngineRuleID: "--fix", Location: model.Location{Path: "c.py"}},
		{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: "notes.txt"}},
		{EngineID: "ruff", EngineRuleID: "F401", Location: model.Location{Path: "d.py"}, Suppressed: &model.Suppression{Kind: "inline"}},
		{EngineID: "gitleaks", EngineRuleID: "F401", Location: model.Location{Path: "e.py"}},
	}
	tg, ok := ruffClass{}.Select(fs)
	if !ok || strings.Join(tg.Files, ",") != "a.py,pkg/b.pyi" || strings.Join(tg.Rules, ",") != "E501,F401" || len(tg.Keys) != 2 {
		t.Fatalf("%+v", tg)
	}
	if _, ok := (ruffClass{}).Select(fs[2:]); ok {
		t.Fatal("selected unusable findings")
	}
}

func TestNpmSelectAndAllowed(t *testing.T) {
	fs := []model.Finding{
		{EngineID: "npm-audit", EngineRuleID: "GHSA-1", Location: model.Location{Path: "web/package-lock.json", Logical: "minimist@1.2.0"}},
		{EngineID: "npm-audit", EngineRuleID: "GHSA-2", Location: model.Location{Path: "web/package-lock.json", Logical: "@scope/pkg@2.0.0"}},
		{EngineID: "npm-audit", EngineRuleID: "GHSA-3", Location: model.Location{Path: "package.json", Logical: "left-pad@1.0.0"}},
		{EngineID: "npm-audit", EngineRuleID: "GHSA-4", Location: model.Location{Path: "scripts/run.sh", Logical: "x@1"}},
	}
	tg, ok := npmClass{}.Select(fs)
	if !ok || strings.Join(tg.Dirs, ",") != ".,web" || len(tg.IDs) != 3 || !tg.IDs["web|@scope/pkg"] || !tg.IDs["web|minimist"] || !tg.IDs[".|left-pad"] {
		t.Fatalf("%+v", tg)
	}
	c := npmClass{}
	for p, want := range map[string]bool{"web/package-lock.json": true, "web/package.json": true, "package.json": true,
		"other/package.json": false, "web/node_modules/x/package.json": false, "web/index.js": false, ".github/workflows/a.yml": false} {
		if c.Allowed(tg, p, "M") != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
	if c.Allowed(tg, "web/package.json", "D") {
		t.Error("delete allowed")
	}
}

type fakeExec struct {
	cmds []Cmd
	out  map[string]string // by subcommand
}

func (f *fakeExec) Run(_ context.Context, c Cmd) (ExecResult, error) {
	f.cmds = append(f.cmds, c)
	return ExecResult{Stdout: f.out[c.Argv[1]]}, nil
}

func TestNpmFixArgvIgnoresScripts(t *testing.T) {
	x := &fakeExec{}
	dir := npmDirs(t, "web", ".")
	tg := Target{Dirs: []string{"web", "."}}
	if err := (npmClass{}).Fix(context.Background(), Env{Exec: x, Environ: []string{"PATH=/bin"}}, dir, tg); err != nil {
		t.Fatal(err)
	}
	if len(x.cmds) != 2 {
		t.Fatalf("%v", x.cmds)
	}
	for i, c := range x.cmds {
		a := strings.Join(c.Argv, " ")
		if !strings.HasPrefix(a, "npm audit fix") || !strings.Contains(a, "--ignore-scripts") || !strings.Contains(a, "--package-lock-only") || strings.Contains(a, "--force") || strings.Contains(a, "sh -c") {
			t.Errorf("argv %s", a)
		}
		if !strings.Contains(strings.Join(c.Env, " "), "npm_config_ignore_scripts=true") {
			t.Errorf("env %v", c.Env)
		}
		if want := filepath.Join(dir, []string{"web", "."}[i]); filepath.Clean(c.Dir) != want {
			t.Errorf("dir %s want %s", c.Dir, want)
		}
	}
}

func TestNpmScanParses(t *testing.T) {
	x := &fakeExec{out: map[string]string{"audit": `{"vulnerabilities":{"minimist":{},"lodash":{}}}`}}
	got, err := (npmClass{}).Scan(context.Background(), Env{Exec: x}, npmDirs(t, "web"), Target{Dirs: []string{"web"}})
	if err != nil || len(got) != 2 || !got["web|minimist"] {
		t.Fatalf("%v %v", got, err)
	}
	x.out["audit"] = `{"error":{"code":"ENOLOCK"}}`
	if _, err := (npmClass{}).Scan(context.Background(), Env{Exec: x}, npmDirs(t, "web"), Target{Dirs: []string{"web"}}); err == nil {
		t.Fatal("npm error accepted")
	}
	x.out["audit"] = `not json`
	if _, err := (npmClass{}).Scan(context.Background(), Env{Exec: x}, npmDirs(t, "web"), Target{Dirs: []string{"web"}}); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestRuffSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.py"), []byte("x"), 0o644)
	os.Symlink("a.py", filepath.Join(dir, "l.py"))
	x := &fakeExec{}
	err := (ruffClass{}).Fix(context.Background(), Env{Exec: x, RuffExe: func(context.Context) (string, error) { return "/r/ruff", nil }}, dir,
		Target{Files: []string{"a.py", "l.py", "gone.py"}, Rules: []string{"F401"}})
	if err != nil || len(x.cmds) != 1 || strings.Join(x.cmds[0].Argv[len(x.cmds[0].Argv)-2:], " ") != "-- ./a.py" {
		t.Fatalf("%v %v", err, x.cmds)
	}
}

func TestFixersRejectSymlinkedDirs(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "a.py"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(outside, "package.json"), []byte("{}"), 0o644)
	os.WriteFile(filepath.Join(outside, "package-lock.json"), []byte("{}"), 0o644)
	os.Symlink(outside, filepath.Join(dir, "evil"))
	x := &fakeExec{}
	err := (ruffClass{}).Fix(context.Background(), Env{Exec: x, RuffExe: func(context.Context) (string, error) { return "/r/ruff", nil }}, dir,
		Target{Files: []string{"evil/a.py"}, Rules: []string{"F401"}})
	if err == nil || len(x.cmds) != 0 {
		t.Fatalf("ruff followed symlinked dir: %v %v", err, x.cmds)
	}
	if err := (npmClass{}).Fix(context.Background(), Env{Exec: x}, dir, Target{Dirs: []string{"evil"}}); err == nil || len(x.cmds) != 0 {
		t.Fatalf("npm fix followed symlinked dir: %v %v", err, x.cmds)
	}
	if _, err := (npmClass{}).Scan(context.Background(), Env{Exec: x}, dir, Target{Dirs: []string{"evil"}}); err == nil || len(x.cmds) != 0 {
		t.Fatalf("npm scan followed symlinked dir: %v %v", err, x.cmds)
	}
	if noSymlinkPath(dir, "../x") || noSymlinkPath(dir, "/etc") {
		t.Fatal("escape accepted")
	}
}

func npmDirs(t *testing.T, dirs ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range dirs {
		p := filepath.Join(root, d)
		os.MkdirAll(p, 0o755)
		os.WriteFile(filepath.Join(p, "package.json"), []byte("{}"), 0o644)
		os.WriteFile(filepath.Join(p, "package-lock.json"), []byte("{}"), 0o644)
	}
	return root
}
