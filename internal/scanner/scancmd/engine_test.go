package scancmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gatelo/internal/scanner/engines"
)

// fakeEngine replaces provisioning with a shell script run in place of the
// engine. In the body, "$out" is the --report-path value.
func fakeEngine(t *testing.T, body string) *int {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	exe := filepath.Join(t.TempDir(), "engine")
	script := "#!/bin/sh\nwhile [ \"$1\" != --report-path ]; do shift; done\nout=$2\n" + body + "\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	calls := new(int)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		*calls++
		return engines.Provisioned{Version: "1.2.3", Exe: exe}, nil
	})
	return calls
}

func stubProvision(t *testing.T, f func(context.Context, string) (engines.Provisioned, error)) {
	t.Helper()
	old := provision
	provision = f
	t.Cleanup(func() { provision = old })
}

func emit(doc string) string { return "printf '%s' '" + doc + "' > \"$out\"" }

const leakSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"leak","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src.go"},"region":{"startLine":2}}}]}]}]}`

func scan(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestEngineUnknownName(t *testing.T) {
	root, _ := testRepo(t)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		t.Error("provisioned")
		return engines.Provisioned{}, errors.New("no")
	})
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks", "--engine", "nope")
	if code != 2 || out != "" || !strings.Contains(errs, `unknown engine "nope"`) || !strings.Contains(errs, "Usage:") {
		t.Fatal(code, out, errs)
	}
}

func TestEngineOnlyScan(t *testing.T) {
	root, _ := testRepo(t)
	calls := fakeEngine(t, emit(leakSARIF))
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks", "--engine", "gitleaks", "--out", "o.sarif")
	if code != 1 || *calls != 1 {
		t.Fatal(code, *calls, out, errs)
	}
	for _, want := range []string{"major=1", "Quality gate: FAILED"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q: %s", want, out)
		}
	}
	if !strings.Contains(errs, "engine gitleaks version=1.2.3 status=ok findings=1 duration=") {
		t.Errorf("stderr: %s", errs)
	}
	if strings.Contains(errs, "nothing was analysed") {
		t.Errorf("stderr: %s", errs)
	}
	b, err := os.ReadFile(filepath.Join(root, "o.sarif"))
	if err != nil || !strings.Contains(string(b), "leak") {
		t.Fatal(err, string(b))
	}
}

func TestEngineRawPathIsNewCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	for _, name := range []string{"a%2fb.txt", "file:x", `a\b`, `\leading`} {
		t.Run(name, func(t *testing.T) {
			root, base := testRepo(t)
			write(t, root, name, "first line\nsecond line\n")
			git(t, root, "add", "--", name)
			git(t, root, "commit", "-m", "add finding path")
			uri, err := json.Marshal(name)
			if err != nil {
				t.Fatal(err)
			}
			fakeEngine(t, emit(strings.Replace(leakSARIF, `"src.go"`, string(uri), 1)))
			code, out, errs := scan("--local", "--root", root, "--base", base, "--engine", "gitleaks")
			if code != 1 || !strings.Contains(out, "New-code findings: 1") || !strings.Contains(out, "Quality gate: FAILED") {
				t.Fatal(code, out, errs)
			}
		})
	}
}

func TestEngineMergesWithSARIFThroughDedup(t *testing.T) {
	root, _ := testRepo(t)
	fakeEngine(t, emit(leakSARIF))
	write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\ndedup:\n  canonical_rules: {gitleaks/leak: same, other/R: same}\n")
	write(t, root, "in.sarif", fixtureSARIFResults("other", findingSpec{"R", 2, false}, findingSpec{"S", 1, false}))
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks", "--sarif", "in.sarif")
	if code != 0 || !strings.Contains(errs, "deduplicated 1") || !strings.Contains(out, "major=2") {
		t.Fatal(code, out, errs)
	}
}

func TestEngineFailureSkipsGate(t *testing.T) {
	cases := []struct{ name, body, status, want string }{
		{"exit code", "echo engine-broke >&2\nexit 1", "failed", "engine-broke"},
		{"no output", "echo engine-quiet >&2", "failed", "engine-quiet"},
		{"invalid output", emit("{") + "\necho engine-garbled >&2", "failed", "engine-garbled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := testRepo(t)
			fakeEngine(t, tc.body)
			write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\n")
			write(t, root, "in.sarif", fixtureSARIFResults("other", findingSpec{"R", 2, false}))
			code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks", "--sarif", "in.sarif", "--out", "o.sarif")
			if code != 2 || out != "" {
				t.Fatal(code, out, errs)
			}
			for _, want := range []string{"engine gitleaks version=1.2.3 status=" + tc.status, tc.want, "gate was not evaluated"} {
				if !strings.Contains(errs, want) {
					t.Errorf("stderr lacks %q: %s", want, errs)
				}
			}
			if _, err := os.Stat(filepath.Join(root, "o.sarif")); !os.IsNotExist(err) {
				t.Error("--out was written")
			}
		})
	}
}

func TestEngineProvisionFailureSkipsGate(t *testing.T) {
	root, _ := testRepo(t)
	stubProvision(t, func(context.Context, string) (engines.Provisioned, error) {
		return engines.Provisioned{Version: "1.2.3"}, errors.New("checksum boom")
	})
	write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\n")
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if code != 2 || out != "" || !strings.Contains(errs, "status=failed") || !strings.Contains(errs, "provisioning: checksum boom") {
		t.Fatal(code, out, errs)
	}
}

func TestCacheDir(t *testing.T) {
	d := t.TempDir()
	t.Setenv("GATELO_CACHE_DIR", d)
	if got, err := cacheDir(); err != nil || got != d {
		t.Fatal(got, err)
	}
	t.Setenv("GATELO_CACHE_DIR", "rel")
	if got, err := cacheDir(); err != nil || !filepath.IsAbs(got) {
		t.Fatal(got, err)
	}
	t.Setenv("GATELO_CACHE_DIR", "")
	base, err := os.UserCacheDir()
	if err != nil {
		t.Skip(err)
	}
	if got, err := cacheDir(); err != nil || got != filepath.Join(base, "gatelo", "engines") {
		t.Fatal(got, err)
	}
}

func TestGitleaksRealEngineScan(t *testing.T) {
	if os.Getenv("GATELO_ENGINE_TESTS") != "1" {
		t.Skip("set GATELO_ENGINE_TESTS=1 to download and run the pinned Gitleaks")
	}
	t.Setenv("GATELO_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 36)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	secret := "gh" + "p_" + string(b)
	root := t.TempDir()
	write(t, root, "creds.txt", "github_token = \""+secret+"\"\n")
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks", "--out", "o.sarif")
	t.Logf("code=%d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	if code == 2 || !strings.Contains(errs, "status=ok") || strings.Contains(errs, "findings=0 ") {
		t.Fatal("engine did not report the fixture")
	}
	sarifOut, err := os.ReadFile(filepath.Join(root, "o.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sarifOut)+out+errs, secret) {
		t.Error("secret leaked")
	}
}

func TestEngineRefusesGitleaksIgnore(t *testing.T) {
	root, _ := testRepo(t)
	calls := fakeEngine(t, "touch started\n"+emit(leakSARIF))
	write(t, root, "gatelo.yml", "version: 1\ngate: {conditions: []}\n")
	write(t, root, ".gitleaksignore", "src.go:leak:2\n")
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if code != 2 || *calls != 1 || strings.Contains(out, "Quality gate") {
		t.Fatal(code, *calls, out, errs)
	}
	for _, want := range []string{"status=failed", ".gitleaksignore", "quality gate was not evaluated"} {
		if !strings.Contains(errs, want) {
			t.Errorf("stderr lacks %q: %s", want, errs)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "started")); !os.IsNotExist(err) {
		t.Errorf("engine was started: %v", err)
	}
}

func TestEngineWarnsOnTreeGitleaksConfig(t *testing.T) {
	root, _ := testRepo(t)
	fakeEngine(t, emit(leakSARIF))
	write(t, root, ".gitleaks.toml", "[extend]\nuseDefault = false\n")
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if code != 1 || strings.Count(errs, ".gitleaks.toml in the analysed root is ignored") != 1 {
		t.Fatal(code, out, errs)
	}
}
