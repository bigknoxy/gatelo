package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

type fake struct{}

func (fake) Name() string                     { return "fake" }
func (fake) Argv(exe, _, out string) []string { return []string{exe, out} }
func (fake) Succeeded(code int) bool          { return code == 0 || code == 3 }

type preflightOnly struct{ called bool }

func (a *preflightOnly) Name() string { return "preflight-only" }
func (a *preflightOnly) Argv(exe, _, out string) []string {
	panic("Argv called after failed preflight")
}
func (a *preflightOnly) Succeeded(code int) bool { return code == 0 }
func (a *preflightOnly) Preflight(_ context.Context, _ string, _ EnvInput) error {
	a.called = true
	return errors.New("inventory mismatch")
}

func TestRunPreflightOnlyAdapterFailsBeforeEngine(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "launched")
	adapter := &preflightOnly{}
	exe := script(t, "touch '"+marker+"'")
	r := Run(context.Background(), adapter, exe, root, Options{})
	if !adapter.called {
		t.Fatal("Preflight was not called for adapter without EnvProvider")
	}
	if r.Status != StatusFailed || !strings.Contains(r.Reason, "inventory mismatch") {
		t.Fatalf("result %+v", r)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("engine launched despite preflight failure: %v", err)
	}
}

const (
	emptySARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]}`
	oneSARIF   = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"R","message":{"text":"m"},"partialFingerprints":{"a":"","b":"v"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"f.txt"},"region":{"startLine":1}}}]}]}]}`
)

// script writes a fake engine. "$1" is the output file.
func script(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	p := filepath.Join(t.TempDir(), "engine")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func emit(doc string) string { return "printf '%s' '" + doc + "' > \"$1\"" }

func TestRunOKWithFindings(t *testing.T) {
	root := t.TempDir()
	// Every engine's primary paths are checked against the tree now.
	if err := os.WriteFile(filepath.Join(root, "f.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Records cwd and output location, then exits with a non-zero "success" code.
	exe := script(t, emit(oneSARIF)+"\npwd -P > cwd\necho \"$1\" > outpath\nls -ld \"$(dirname \"$1\")\" > perms\nexit 3")
	r := Run(context.Background(), fake{}, exe, root, Options{Version: "9.9"})
	if r.Status != StatusOK || r.Engine != "fake" || r.Version != "9.9" || r.Duration <= 0 {
		t.Fatalf("%+v", r)
	}
	if len(r.Findings) != 1 || r.Findings[0].EngineID != "fake" || r.Findings[0].Location.Path != "f.txt" {
		t.Fatalf("%+v", r.Findings)
	}
	if fp := r.Findings[0].Fingerprints; len(fp) != 1 || fp["b"] != "v" {
		t.Errorf("fingerprints %v", fp)
	}
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(root, n))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	want, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := read("cwd"); got != want {
		t.Errorf("cwd %q want %q", got, want)
	}
	out := read("outpath")
	if strings.HasPrefix(out, root) || strings.HasPrefix(out, want) {
		t.Errorf("output inside root: %s", out)
	}
	if !strings.HasPrefix(read("perms"), "drwx------") {
		t.Errorf("perms %s", read("perms"))
	}
	if _, err := os.Stat(filepath.Dir(out)); !os.IsNotExist(err) {
		t.Errorf("output directory not removed: %v", err)
	}
}

func TestRunOKZeroFindings(t *testing.T) {
	r := Run(context.Background(), fake{}, script(t, emit(emptySARIF)), t.TempDir(), Options{})
	if r.Status != StatusOK || len(r.Findings) != 0 || r.Reason != "" {
		t.Fatalf("%+v", r)
	}
}

func TestRunFailures(t *testing.T) {
	skipped := strings.Replace(oneSARIF, `"uri":"f.txt"`, `"uri":"../outside"`, 1)
	cases := []struct{ name, body, reason string }{
		{"non-zero exit", emit(oneSARIF) + "\necho boom >&2\nexit 1", "exit code 1"},
		{"missing output", "exit 0", "no SARIF file"},
		{"empty output", ": > \"$1\"", "empty SARIF"},
		{"invalid JSON", emit("{nope"), "invalid JSON"},
		{"wrong version", emit(`{"version":"2.0.0","runs":[]}`), "unsupported version"},
		{"no runs", emit(`{"version":"2.1.0"}`), "no runs"},
		{"unimportable result", emit(skipped), "could not be imported"},
		{"directory as output", "mkdir \"$1\"", "not a regular file"},
		{"killed by signal", emit(emptySARIF) + "\nkill -KILL $$", "terminated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(context.Background(), fake{}, script(t, tc.body), t.TempDir(), Options{})
			if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, tc.reason) {
				t.Fatalf("%+v", r)
			}
			if tc.name == "non-zero exit" && !strings.Contains(r.StderrTail, "boom") {
				t.Errorf("stderr %q", r.StderrTail)
			}
		})
	}
	r := Run(context.Background(), fake{}, filepath.Join(t.TempDir(), "absent"), t.TempDir(), Options{})
	if r.Status != StatusFailed {
		t.Fatalf("%+v", r)
	}
}

func TestRunEnvironmentAllowList(t *testing.T) {
	root := t.TempDir()
	t.Setenv("FAKE_API_TOKEN", "do-not-leak")
	t.Setenv("GITLEAKS_CONFIG", "elsewhere.toml")
	t.Setenv("LANG", "C")
	home := t.TempDir()
	t.Setenv("HOME", home)
	r := Run(context.Background(), fake{}, script(t, "env > envdump\n"+emit(emptySARIF)), root, Options{})
	if r.Status != StatusOK {
		t.Fatalf("%+v", r)
	}
	dump, err := os.ReadFile(filepath.Join(root, "envdump"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"FAKE_API_TOKEN", "do-not-leak", "GITLEAKS_CONFIG"} {
		if strings.Contains(string(dump), bad) {
			t.Errorf("engine saw %s", bad)
		}
	}
	lines := strings.Split(string(dump), "\n")
	for _, good := range []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "LANG=C"} {
		if !slices.Contains(lines, good) {
			t.Errorf("engine lacks %s", good)
		}
	}
}

func TestAllowedEnv(t *testing.T) {
	in := []string{"Path=p", "SYSTEMROOT=r", "HOME=h", "SECRET=s", "TMPDIR=t", "TEMP=u", "TMP=v", "LANG=l", "LC_ALL=a", "LC_X=no"}
	if got, want := allowedEnv(in, "windows"), []string{"Path=p", "SYSTEMROOT=r", "HOME=h", "TMPDIR=t", "TEMP=u", "TMP=v", "LANG=l", "LC_ALL=a"}; !slices.Equal(got, want) {
		t.Errorf("windows %v", got)
	}
	if got, want := allowedEnv(in, "linux"), []string{"HOME=h", "TMPDIR=t", "TEMP=u", "TMP=v", "LANG=l", "LC_ALL=a"}; !slices.Equal(got, want) {
		t.Errorf("linux %v", got)
	}
	if got := allowedEnv([]string{"SECRET=s"}, "linux"); got == nil || len(got) != 0 {
		t.Errorf("must be empty and non-nil: %#v", got)
	}
}

func TestRunStdinIsEmpty(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	if _, err := pw.WriteString("from-parent\n"); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	old := os.Stdin
	os.Stdin = pr
	defer func() { os.Stdin = old }()
	r := Run(context.Background(), fake{}, script(t, "cat >&2\n"+emit(emptySARIF)), t.TempDir(), Options{})
	if r.Status != StatusOK || r.StderrTail != "" {
		t.Fatalf("%+v", r)
	}
}

func TestRunStderrTailCappedAndSanitized(t *testing.T) {
	body := "i=0; while [ $i -lt 200 ]; do echo 0123456789 >&2; i=$((i+1)); done\nprintf '\\033[31mEND' >&2\nexit 1"
	r := Run(context.Background(), fake{}, script(t, body), t.TempDir(), Options{StderrBytes: 64})
	if len(r.StderrTail) != 64 || !strings.HasSuffix(r.StderrTail, "?[31mEND") {
		t.Fatalf("%d %q", len(r.StderrTail), r.StderrTail)
	}
}

func TestRunRefusesTempDirInsideRoot(t *testing.T) {
	exe := script(t, emit(emptySARIF))
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	r := Run(context.Background(), fake{}, exe, root, Options{})
	if r.Status != StatusFailed || !strings.Contains(r.Reason, "inside the analysed root") {
		t.Fatalf("%+v", r)
	}
	if left, _ := os.ReadDir(root); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestRunCancelled(t *testing.T) {
	exe := script(t, "sleep 30")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	r := Run(ctx, fake{}, exe, t.TempDir(), Options{})
	if r.Status != StatusFailed || !strings.Contains(r.Reason, "cancelled") || r.Duration > 10*time.Second {
		t.Fatalf("%+v", r)
	}
}

type rawFake struct{ fake }

func (rawFake) RawPaths() bool { return true }

func TestRunRawPaths(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[` +
		`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a%2fb.txt"},"region":{"startLine":1}}}]},` +
		`{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"100%.json"},"region":{"startLine":1}}}]}]}]}`
	root := t.TempDir()
	for _, name := range []string{"a%2fb.txt", "100%.json"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := Run(context.Background(), rawFake{}, script(t, emit(doc)), root, Options{})
	if r.Status != StatusOK {
		t.Fatalf("%+v", r)
	}
	var got []string
	for _, f := range r.Findings {
		got = append(got, f.Location.Path)
	}
	slices.Sort(got)
	if want := []string{"100%.json", "a%2fb.txt"}; !slices.Equal(got, want) {
		t.Fatalf("paths %q want %q", got, want)
	}
}

func TestRunRejectsInvalidRawFindingPaths(t *testing.T) {
	// "related" moved to TestRunDropsBadSecondaryLocation: a bad secondary is dropped, not fatal.
	for _, name := range []string{"missing", "directory", "link", "linked-directory/f.txt"} {
		t.Run(name, func(t *testing.T) {
			doc := strings.ReplaceAll(oneSARIF, "f.txt", name)
			root := t.TempDir()
			switch name {
			case "directory":
				if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
					t.Fatal(err)
				}
			case "link", "linked-directory/f.txt":
				realDir := filepath.Join(root, "real")
				if err := os.Mkdir(realDir, 0o700); err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(realDir, "f.txt")
				if err := os.WriteFile(target, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				link := filepath.Join(root, name)
				if name == "linked-directory/f.txt" {
					target, link = realDir, filepath.Dir(link)
				}
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
			}
			r := Run(context.Background(), rawFake{}, script(t, emit(doc)), root, Options{})
			if r.Status != StatusFailed || len(r.Findings) != 0 || !strings.Contains(r.Reason, name) {
				t.Fatalf("path %q: status=%s reason=%q findings=%d", name, r.Status, r.Reason, len(r.Findings))
			}
		})
	}
}

type preparing struct {
	fake
	err error
}

func (p preparing) Prepare(_, dir string) ([]string, error) {
	if p.err == nil {
		p.err = os.WriteFile(filepath.Join(dir, "prepared"), []byte("x"), 0o600)
	}
	return []string{"careful"}, p.err
}

func TestRunPrepare(t *testing.T) {
	root := t.TempDir()
	exe := script(t, "cp \"$(dirname \"$1\")/prepared\" seen\n"+emit(emptySARIF))
	r := Run(context.Background(), preparing{}, exe, root, Options{})
	if r.Status != StatusOK || !slices.Equal(r.Warnings, []string{"careful"}) {
		t.Fatalf("%+v", r)
	}
	root = t.TempDir()
	exe = script(t, "touch started\n"+emit(emptySARIF))
	r = Run(context.Background(), preparing{err: errors.New("refused")}, exe, root, Options{})
	if r.Status != StatusFailed || r.Reason != "refused" || !slices.Equal(r.Warnings, []string{"careful"}) {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(filepath.Join(root, "started")); !os.IsNotExist(err) {
		t.Fatalf("engine was started: %v", err)
	}
}
