package scancmd

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gatelo/internal/scanner/engines"
	"gatelo/internal/scanner/runner"
)

// An archive engine that requires a toolchain has Provisioned.Interpreter set.
// It must still run its own executable, never the interpreter.
func TestR14ArchiveEngineWithToolchainRunsOwnExecutable(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\n")
	log := filepath.Join(t.TempDir(), "argv")
	exe := writeShellEngine(t, "printf '%s\\n' \"$0\" > '"+log+"'\n"+emit(leakSARIF))
	toolchain := t.TempDir()
	interpreter := filepath.Join(toolchain, "go")
	if err := os.WriteFile(interpreter, []byte("#!/bin/sh\nexit 97\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := engines.Provisioned{Version: "1.2.3", Dir: filepath.Dir(exe), Exe: exe,
		Interpreter: interpreter, Runtimes: map[string]string{"go": toolchain}}
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) { return p, nil })
	stubAdapters(t, []runner.Adapter{plainEngine{name: "gitleaks"}})
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if code != 0 || !strings.Contains(errs, "engine gitleaks version=1.2.3 status=ok findings=1") {
		t.Fatal(code, out, errs)
	}
	if got, err := os.ReadFile(log); err != nil || string(got) != exe+"\n" {
		t.Fatalf("started %q (%v), want %q", got, err, exe)
	}
}

func TestR14LaunchOptions(t *testing.T) {
	runtimes := map[string]string{"python": "/c/r"}
	for name, c := range map[string]struct {
		in   engines.Provisioned
		exe  string
		want runner.Options
	}{
		"schema 1": {engines.Provisioned{Version: "1", Dir: "/c/e", Exe: "/c/e/x", Runtimes: map[string]string{}},
			"/c/e/x", runner.Options{Version: "1", Runtimes: map[string]string{}}},
		"toolchain": {engines.Provisioned{Version: "1", Dir: "/c/e", Exe: "/c/e/x", Interpreter: "/c/r/go", Runtimes: runtimes},
			"/c/e/x", runner.Options{Version: "1", Runtimes: runtimes}},
		"file set": {engines.Provisioned{Version: "1", Dir: "/c/e", Entry: "/c/e/boot.py", Interpreter: "/c/r/python3", Runtimes: runtimes},
			"", runner.Options{Version: "1", Runtimes: runtimes, InstallDir: "/c/e", Entry: "/c/e/boot.py", Interpreter: "/c/r/python3"}},
	} {
		exe, got, err := launch(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if exe != c.exe || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: launch = %q %+v, want %q %+v", name, exe, got, c.exe, c.want)
		}
	}
}

// The command line of a schema 1 engine is byte for byte what it was before
// Provision: the executable and the Gitleaks flags, nothing in front.
func TestR14SchemaOneArgvUnchanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	root, _ := testRepo(t)
	write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\n")
	log := filepath.Join(t.TempDir(), "argv")
	exe := filepath.Join(t.TempDir(), "engine")
	script := "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\" > '" + log + "'\n" +
		"while [ \"$1\" != --report-path ]; do shift; done\nout=$2\n" + emit(leakSARIF) + "\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		return engines.Provisioned{Version: "1.2.3", Dir: filepath.Dir(exe), Exe: exe, Runtimes: map[string]string{}}, nil
	})
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if !strings.Contains(errs, "engine gitleaks version=1.2.3 status=ok findings=1") {
		t.Fatal(code, out, errs)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(got) != 14 {
		t.Fatalf("argv = %q", got)
	}
	report := got[12]
	want := []string{exe, "dir", "--no-banner", "--redact=100", "--ignore-gitleaks-allow",
		"--config", filepath.Join(filepath.Dir(report), "gitleaks.toml"),
		"--exit-code", "0", "--report-format", "sarif", "--report-path"}
	if !reflect.DeepEqual(got[:12], want) || got[13] != "." || filepath.Base(report) != "result.sarif" {
		t.Fatalf("argv = %q", got)
	}
}
