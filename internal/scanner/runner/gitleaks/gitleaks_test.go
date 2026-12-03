package gitleaks

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"gatelo/internal/scanner/sarif"
)

func TestGitleaksArgv(t *testing.T) {
	got := Adapter{}.Argv("/x/gitleaks", "/repo", "/tmp/o.sarif")
	want := []string{"/x/gitleaks", "dir", "--no-banner", "--redact=100", "--ignore-gitleaks-allow", "--config", filepath.Join("/tmp", "gitleaks.toml"), "--exit-code", "0", "--report-format", "sarif", "--report-path", "/tmp/o.sarif", "."}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if !(Adapter{}).Succeeded(0) || (Adapter{}).Succeeded(1) || (Adapter{}).Succeeded(126) {
		t.Fatal("exit codes")
	}
}

// The file the engine is told to load must exist while it runs, hold only the
// extension of the built-in rules, and live outside the analysed root.
func TestGitleaksPinnedConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a%2fb.txt"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := fakeGitleaks(t, `while [ $# -gt 0 ]; do
case $1 in --config) cfg=$2;; --report-path) out=$2;; esac
shift
done
cat "$cfg" > seen || exit 1
echo "$cfg" > cfgpath
printf '%s' '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a%2fb.txt"},"region":{"startLine":1}}}]}]}]}' > "$out"`)
	r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{})
	if r.Status != runner.StatusOK || len(r.Warnings) != 0 {
		t.Fatalf("%+v", r)
	}
	// Gitleaks paths are not percent-encoded, so the adapter must ask for them as is.
	if len(r.Findings) != 1 || r.Findings[0].Location.Path != "a%2fb.txt" {
		t.Errorf("findings %+v", r.Findings)
	}
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(root, n))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := read("seen"); got != "[extend]\nuseDefault = true\n" {
		t.Errorf("config %q", got)
	}
	cfg := strings.TrimSpace(read("cfgpath"))
	if filepath.Base(cfg) != "gitleaks.toml" || strings.HasPrefix(cfg, root) {
		t.Errorf("config path %s", cfg)
	}
}

func TestGitleaksRefusesIgnoreFile(t *testing.T) {
	kinds := map[string]func(path string) error{
		"file":             func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"directory":        func(p string) error { return os.Mkdir(p, 0o700) },
		"dangling symlink": func(p string) error { return os.Symlink("does-not-exist", p) },
	}
	for name, create := range kinds {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			exe := fakeGitleaks(t, "touch started")
			if err := create(filepath.Join(root, ".gitleaksignore")); err != nil {
				t.Fatal(err)
			}
			r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{})
			if r.Status != runner.StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, ".gitleaksignore") {
				t.Fatalf("%+v", r)
			}
			if _, err := os.Stat(filepath.Join(root, "started")); !os.IsNotExist(err) {
				t.Errorf("engine was started: %v", err)
			}
		})
	}
}

func TestGitleaksWarnsOnTreeConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".gitleaks.toml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	warnings, err := Adapter{}.Prepare(root, t.TempDir())
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], ".gitleaks.toml") {
		t.Fatal(warnings, err)
	}
}

func fakeGitleaks(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	exe := filepath.Join(t.TempDir(), "gitleaks")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return exe
}

// fakeSecret builds a token-shaped value at run time, so no scannable string
// is committed.
func fakeSecret(t *testing.T) string {
	t.Helper()
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 36)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "gh" + "p_" + string(b)
}

func assertNoSecret(t *testing.T, secret string, r runner.Result) {
	t.Helper()
	var out bytes.Buffer
	if err := sarif.Write(&out, sarif.Tool{Name: "gatelo"}, r.Findings); err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		values := []string{f.Message, f.LineHash, f.BlockHash, f.Location.Path, f.EngineRuleID}
		for k, v := range f.Fingerprints {
			values = append(values, k, v)
		}
		for _, v := range values {
			if strings.Contains(v, secret) {
				t.Error("finding contains the secret")
			}
		}
	}
	if strings.Contains(out.String(), secret) {
		t.Error("written SARIF contains the secret")
	}
	if strings.Contains(r.StderrTail, secret) {
		t.Error("stderr contains the secret")
	}
}

// Even if an engine put a secret in a region snippet, the importer must not
// carry it into findings or the written SARIF.
func TestGitleaksSnippetIsNotCarried(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	secret := fakeSecret(t)
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"github-pat","message":{"text":"github-pat has detected secret for file creds.txt."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"creds.txt"},"region":{"startLine":1,"snippet":{"text":"` + secret + `"}}}}]}]}]}`
	dir := t.TempDir()
	data := filepath.Join(dir, "doc")
	exe := filepath.Join(dir, "gitleaks")
	if err := os.WriteFile(data, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	// The script writes to whatever follows --report-path.
	body := "#!/bin/sh\nwhile [ \"$1\" != --report-path ]; do shift; done\ncat '" + data + "' > \"$2\"\n"
	if err := os.WriteFile(exe, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "creds.txt"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{})
	if r.Status != runner.StatusOK || len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
	// The document has no level, like real Gitleaks output.
	if r.Findings[0].Severity != model.SeverityMajor {
		t.Errorf("severity %q", r.Findings[0].Severity)
	}
	assertNoSecret(t, secret, r)
}

func TestGitleaksRealEngine(t *testing.T) {
	if os.Getenv("GATELO_ENGINE_TESTS") != "1" {
		t.Skip("set GATELO_ENGINE_TESTS=1 to download and run the pinned Gitleaks")
	}
	lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m, err := engines.New(lock, engines.Options{CacheDir: filepath.Join(t.TempDir(), "cache")})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := m.Ensure(context.Background(), "gitleaks")
	if err != nil {
		t.Fatal(err)
	}
	secret := fakeSecret(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "creds.txt"), []byte("github_token = \""+secret+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{Version: lock.Engine("gitleaks").Version})
	if r.Status != runner.StatusOK || len(r.Findings) == 0 {
		t.Fatalf("status=%s reason=%s stderr=%s findings=%d", r.Status, r.Reason, r.StderrTail, len(r.Findings))
	}
	for _, f := range r.Findings {
		t.Logf("%s %s:%d %s %q", f.EngineRuleID, f.Location.Path, f.Location.StartLine, f.Severity, f.Message)
		if f.Location.Path != "creds.txt" {
			t.Errorf("path %q", f.Location.Path)
		}
	}
	assertNoSecret(t, secret, r)
}
