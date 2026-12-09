package execcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestInjectEnv(t *testing.T) {
	root := tree(t, "a.cs")
	out := filepath.Join(t.TempDir(), "exec")
	inj, err := Inject(InjectOptions{Root: root, Out: out, Base: []string{"PATH=/bin"}, AnalyzerPaths: []string{"/n/a.dll", "/n/cs/b.dll"}})
	if err != nil {
		t.Fatal(err)
	}
	env := envMap(inj.Env)
	for k, v := range map[string]string{
		"GateloForceCompile": "true", "GateloDisableTwae": "true", "UseSharedCompilation": "false",
		"MSBUILDDISABLENODEREUSE": "1", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "PATH": "/bin",
		"GateloOutDir": filepath.ToSlash(out), "GateloAnalyzerPaths": "/n/a.dll;/n/cs/b.dll",
	} {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
	for _, k := range []string{"CustomBeforeMicrosoftCommonProps", "CustomAfterMicrosoftCommonTargets", "GateloGlobalConfig"} {
		p := env[k]
		if p == "" {
			t.Fatalf("%s not set", k)
		}
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", k, err)
		}
		if strings.HasPrefix(p, root) {
			t.Errorf("%s inside the analysed root: %s", k, p)
		}
	}
	dir := inj.Dir
	inj.Cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("temp dir not removed: %v", err)
	}
}

func TestInjectSDKAnalyzersLeavesPinUnset(t *testing.T) {
	root := tree(t, "a.cs")
	inj, err := Inject(InjectOptions{Root: root, Out: filepath.Join(t.TempDir(), "o")})
	if err != nil {
		t.Fatal(err)
	}
	defer inj.Cleanup()
	if v, ok := envMap(inj.Env)["GateloAnalyzerPaths"]; ok && v != "" {
		t.Errorf("GateloAnalyzerPaths = %q with no pinned analyzers", v)
	}
}

func TestInjectChainsExistingCustomProps(t *testing.T) {
	root := tree(t, "a.cs")
	ext := t.TempDir()
	before := filepath.Join(ext, "my&before.props")
	after := filepath.Join(ext, "after.targets")
	inj, err := Inject(InjectOptions{
		Root: root, Out: filepath.Join(t.TempDir(), "o"),
		Base: []string{"CustomBeforeMicrosoftCommonProps=" + before, "CustomAfterMicrosoftCommonTargets=" + after},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inj.Cleanup()
	env := envMap(inj.Env)
	props, _ := os.ReadFile(env["CustomBeforeMicrosoftCommonProps"])
	targets, _ := os.ReadFile(env["CustomAfterMicrosoftCommonTargets"])
	if !strings.Contains(string(props), `Import Project="`+filepath.ToSlash(ext)+`/my&amp;before.props" Condition="Exists(`) {
		t.Errorf("props do not chain the original:\n%s", props)
	}
	if !strings.Contains(string(targets), `Import Project="`+filepath.ToSlash(after)+`"`) {
		t.Errorf("targets do not chain the original:\n%s", targets)
	}
	if env["CustomBeforeMicrosoftCommonProps"] == before {
		t.Error("original props not replaced")
	}
	if len(inj.Warnings) == 0 {
		t.Error("no warning about replaced custom props")
	}
}

func TestInjectRefusesUnsafeOut(t *testing.T) {
	root := tree(t, "a.cs")
	existing := t.TempDir()
	linkTarget := t.TempDir()
	cases := map[string]string{"root": root, "parent": filepath.Dir(root), "existing-empty": existing}
	dangling := filepath.Join(t.TempDir(), "dangling")
	if err := os.Symlink(filepath.Join(linkTarget, "new"), dangling); err == nil {
		cases["symlink"] = dangling
		if err := os.Symlink(linkTarget, filepath.Join(root, ".gatelo")); err != nil {
			t.Fatal(err)
		}
		cases["symlinked-parent-in-repo"] = filepath.Join(root, ".gatelo", "exec")
	}
	for name, out := range cases {
		if inj, err := Inject(InjectOptions{Root: root, Out: out}); err == nil {
			inj.Cleanup()
			t.Errorf("%s: Inject accepted out %s", name, out)
		}
	}
	if ents, err := os.ReadDir(linkTarget); err != nil || len(ents) != 0 {
		t.Errorf("wrote through a symlink: %v %v", ents, err)
	}
	if inj, err := Inject(InjectOptions{Root: root, Out: filepath.Join(root, "sub")}); err != nil {
		t.Errorf("fresh out inside root refused: %v", err)
	} else {
		inj.Cleanup()
	}
}

// A previous run's directory is never deleted, whatever marker it carries.
func TestInjectNeverDeletes(t *testing.T) {
	root := tree(t, "a.cs")
	out := t.TempDir()
	for _, f := range []string{".gatelo-exec", "precious.txt"} {
		if err := os.WriteFile(filepath.Join(out, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if inj, err := Inject(InjectOptions{Root: root, Out: out}); err == nil {
		inj.Cleanup()
		t.Error("existing directory accepted")
	}
	if _, err := os.Stat(filepath.Join(out, "precious.txt")); err != nil {
		t.Errorf("file removed: %v", err)
	}
}
