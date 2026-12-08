package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// r8roots holds one temporary root per test for r8abs.
var r8roots sync.Map // *testing.T -> string

// r8abs maps a slash path to a directory below the test's temporary root and
// creates it, so PATH checks that resolve links can find it.
func r8abs(t *testing.T, p string) string {
	t.Helper()
	root, ok := r8roots.Load(t)
	if !ok {
		root = t.TempDir()
		r8roots.Store(t, root)
		t.Cleanup(func() { r8roots.Delete(t) })
	}
	a := filepath.Join(root.(string), filepath.FromSlash(p))
	if err := os.MkdirAll(a, 0o700); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestR8MergeReplacesInPlace(t *testing.T) {
	base := []string{"HOME=h", "LANG=C", "TMP=t"}
	got, err := mergeEnv(base, []string{"NEW=1", "LANG=en=US", "EMPTY="}, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"HOME=h", "LANG=en=US", "TMP=t", "NEW=1", "EMPTY="}; !slices.Equal(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	if want := []string{"HOME=h", "LANG=C", "TMP=t"}; !slices.Equal(base, want) {
		t.Fatalf("base modified: %q", base)
	}
	if got, err := mergeEnv(nil, nil, "linux"); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("%#v %v", got, err)
	}
}

func TestR8MergeWindowsKeyFolding(t *testing.T) {
	base := []string{"Home=old", "X=1", "HOME=older"}
	got, err := mergeEnv(base, []string{"HOME=new"}, "windows")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"HOME=new", "X=1"}; !slices.Equal(got, want) {
		t.Fatalf("windows: got %q want %q", got, want)
	}
	got, err = mergeEnv([]string{"Home=old"}, []string{"HOME=new"}, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Home=old", "HOME=new"}; !slices.Equal(got, want) {
		t.Fatalf("linux: got %q want %q", got, want)
	}
	if _, err := mergeEnv(nil, []string{"A=1", "a=2"}, "windows"); err == nil {
		t.Error("windows: keys differing in case accepted")
	}
	if _, err := mergeEnv(nil, []string{"A=1", "a=2"}, "linux"); err != nil {
		t.Error(err)
	}
	// "Path" is PATH on Windows, so it is held to the PATH rule there.
	if _, err := mergeEnv(nil, []string{"Path=rel"}, "windows"); err == nil {
		t.Error("windows: unchecked Path accepted")
	}
}

func TestR8MergeRejects(t *testing.T) {
	for _, kv := range []string{
		"NOEQUALS-s3cret", "", "=s3cret", "1A=s3cret", "A-B=s3cret", "A B=s3cret", " A=s3cret", "A\n=s3cret", "É=s3cret",
		"LD_PRELOAD=s3cret", "LD_LIBRARY_PATH=s3cret", "ld_audit=s3cret",
		"DYLD_INSERT_LIBRARIES=s3cret", "Dyld_Library_Path=s3cret",
		"NODE_OPTIONS=s3cret", "node_options=s3cret", "NODE_PATH=s3cret",
		"PYTHONPATH=s3cret", "PYTHONSTARTUP=s3cret", "PYTHONHOME=s3cret", "PythonPath=s3cret",
		"BASH_ENV=s3cret", "ENV=s3cret", "env=s3cret",
		"http_proxy=s3cret", "HTTPS_PROXY=s3cret", "No_Proxy=s3cret", "ALL_PROXY=s3cret", "npm_config_proxy=s3cret",
	} {
		for _, goos := range []string{"linux", "windows"} {
			got, err := mergeEnv([]string{"HOME=h"}, []string{"OK=1", kv}, goos)
			if err == nil || got != nil {
				t.Errorf("%s %q accepted: %q", goos, kv, got)
			} else if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("error repeats the entry: %v", err)
			}
		}
	}
	if _, err := mergeEnv(nil, []string{"A=1", "A=1"}, "linux"); err == nil {
		t.Error("duplicate key accepted")
	}
	// Names that only resemble denied ones.
	if _, err := mergeEnv(nil, []string{"LD=1", "ENVX=1", "PROXY=1", "_PROXYX=1", "OLD_X=1", "GOPROXY=off"}, "linux"); err != nil {
		t.Error(err)
	}
}

func TestR8MergePath(t *testing.T) {
	goDir, engine := r8abs(t, "/rt/go"), r8abs(t, "/cache/engine")
	r8abs(t, "/rt/go/bin")
	r8abs(t, "/rt/go/..bin")
	sep := string(filepath.ListSeparator)
	s := string(filepath.Separator)
	ok := []string{goDir, goDir + s + "bin", goDir + s + "..bin", engine, goDir + s + "bin" + sep + engine}
	for _, v := range ok {
		got, err := mergeEnv([]string{"PATH=host"}, []string{"PATH=" + v}, runtime.GOOS, goDir, engine)
		if err != nil || !slices.Equal(got, []string{"PATH=" + v}) {
			t.Errorf("%q: %q %v", v, got, err)
		}
	}
	bad := map[string]string{
		"empty value":      "",
		"empty element":    goDir + sep + sep + engine,
		"leading empty":    sep + goDir,
		"trailing empty":   goDir + sep,
		"relative":         "bin",
		"dot":              ".",
		"relative second":  goDir + sep + "rt" + s + "go",
		"outside":          r8abs(t, "/usr/bin"),
		"outside second":   goDir + sep + r8abs(t, "/usr/bin"),
		"parent":           r8abs(t, "/rt"),
		"prefix trick":     r8abs(t, "/rt/gox"),
		"prefix trick bin": r8abs(t, "/rt/gox/bin"),
		"dot dot out":      goDir + s + ".." + s + "gox",
		"dot dot back":     goDir + s + "link" + s + ".." + s + "bin",
	}
	for name, v := range bad {
		if got, err := mergeEnv(nil, []string{"PATH=" + v}, runtime.GOOS, goDir, engine); err == nil {
			t.Errorf("%s: %q accepted: %q", name, v, got)
		}
	}
	for name, dirs := range map[string][]string{"none": nil, "empty": {""}, "relative": {"."}} {
		if _, err := mergeEnv(nil, []string{"PATH=" + goDir}, runtime.GOOS, dirs...); err == nil {
			t.Errorf("dirs %s: PATH accepted", name)
		}
	}
	// The host's PATH in base is not subject to the rule.
	if _, err := mergeEnv([]string{"PATH=rel"}, []string{"A=1"}, runtime.GOOS); err != nil {
		t.Error(err)
	}
}

// r8fake is an engine whose adapter provides an environment.
type r8fake struct {
	fake
	env func(EnvInput) ([]string, error)
}

func (f r8fake) Env(in EnvInput) ([]string, error) { return f.env(in) }

// r8prepared records that Prepare ran before Env, with the same directory.
type r8prepared struct {
	r8fake
	dir *string
}

func (p r8prepared) Prepare(_, dir string) ([]string, error) {
	*p.dir = dir
	return []string{"prepared"}, nil
}

const r8echo = `printf '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"R","message":{"text":"%s|%s|%s"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"f.txt"},"region":{"startLine":1}}}]}]}]}' "$GATELO_X" "$LANG" "$PATH" > "$1"`

func r8root(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestR8RunProvidedEnvironment(t *testing.T) {
	t.Setenv("LANG", "C")
	exe := script(t, r8echo)
	engineDir := filepath.Dir(exe)
	var prepared string
	a := r8prepared{dir: &prepared}
	a.env = func(in EnvInput) ([]string, error) {
		if in.Dir == "" || in.Dir != prepared || in.Runtimes != nil {
			return nil, errors.New("unexpected input")
		}
		return []string{"GATELO_X=provided", "LANG=replaced", "PATH=" + engineDir}, nil
	}
	r := Run(context.Background(), a, exe, r8root(t), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
	if got, want := r.Findings[0].Message, "provided|replaced|"+engineDir; got != want {
		t.Errorf("engine saw %q want %q", got, want)
	}
}

func TestR8RunEnvironmentFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		env    []string
		err    error
		reason string
	}{
		"hook error":              {err: errors.New("no \x1bruntime"), reason: "environment: no ?runtime"},
		"error with entries":      {env: []string{"A=1"}, err: errors.New("broken"), reason: "environment: broken"},
		"denied key":              {env: []string{"LD_PRELOAD=x"}, reason: "environment: environment key LD_PRELOAD is not allowed"},
		"outside PATH":            {env: []string{"PATH=/usr/bin"}, reason: "outside the runtime and engine directories"},
		"malformed":               {env: []string{"A"}, reason: "has no"},
		"control characters PATH": {env: []string{"PATH=/x\x1b\u202e"}, reason: "PATH element"},
	} {
		t.Run(name, func(t *testing.T) {
			root := r8root(t)
			exe := script(t, "echo ran > ran\n"+emit(oneSARIF))
			a := r8fake{env: func(EnvInput) ([]string, error) { return tc.env, tc.err }}
			r := Run(context.Background(), a, exe, root, Options{})
			if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, tc.reason) {
				t.Fatalf("%+v", r)
			}
			if strings.ContainsAny(r.Reason, "\x1b\u202e") {
				t.Errorf("unsanitized reason %q", r.Reason)
			}
			if _, err := os.Stat(filepath.Join(root, "ran")); !os.IsNotExist(err) {
				t.Error("engine was started")
			}
		})
	}
}

// A hook that adds its own directory to the runtimes does not widen PATH.
func TestR8HookCannotWidenPath(t *testing.T) {
	outside := r8abs(t, "/outside")
	a := r8fake{env: func(in EnvInput) ([]string, error) {
		in.Runtimes["mine"] = outside
		return []string{"PATH=" + outside}, nil
	}}
	in := EnvInput{Runtimes: map[string]string{"go": r8abs(t, "/rt/go")}}
	if _, err := providedEnv(a, nil, r8abs(t, "/cache/engine"), in); err == nil {
		t.Fatal("PATH widened by the hook")
	}
	for _, dir := range []string{"/rt/go/bin", "/cache/engine"} {
		a.env = func(EnvInput) ([]string, error) { return []string{"PATH=" + r8abs(t, dir)}, nil }
		if _, err := providedEnv(a, nil, r8abs(t, "/cache/engine"), in); err != nil {
			t.Error(err)
		}
	}
}

// A link inside an allowed directory that leads outside it is refused, in the
// last element and in an ancestor; an element that does not exist is refused.
func TestR8MergePathLinks(t *testing.T) {
	goDir, outside := r8abs(t, "/rt/go"), r8abs(t, "/outside")
	if err := os.MkdirAll(filepath.Join(outside, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(goDir, "last")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(outside, filepath.Join(goDir, "anc")); err != nil {
		t.Fatal(err)
	}
	inner := r8abs(t, "/rt/go/real")
	if err := os.Symlink(inner, filepath.Join(goDir, "inner")); err != nil {
		t.Fatal(err)
	}
	s := string(filepath.Separator)
	for _, v := range []string{goDir + s + "last", goDir + s + "anc" + s + "bin", goDir + s + "missing"} {
		if _, err := mergeEnv(nil, []string{"PATH=" + v}, runtime.GOOS, goDir); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if _, err := mergeEnv(nil, []string{"PATH=" + goDir + s + "inner"}, runtime.GOOS, goDir); err != nil {
		t.Errorf("link inside the runtime refused: %v", err)
	}
}

// Base keys that fold together on Windows keep only the first entry, with or
// without an override; other systems keep both.
func TestR8MergeBaseDuplicates(t *testing.T) {
	base := []string{"PATH=/safe", "Path=/outside", "B=1"}
	got, err := mergeEnv(base, []string{"LANG=C"}, "windows")
	if err != nil || !slices.Equal(got, []string{"PATH=/safe", "B=1", "LANG=C"}) {
		t.Errorf("windows: %q %v", got, err)
	}
	got, err = mergeEnv(base, nil, "linux")
	if err != nil || !slices.Equal(got, base) {
		t.Errorf("linux: %q %v", got, err)
	}
}

// Variables that weaken or replace TLS trust are refused in any case.
func TestR8MergeRejectsTLSOverrides(t *testing.T) {
	for _, k := range []string{"NODE_TLS_REJECT_UNAUTHORIZED", "node_extra_ca_certs", "SSL_CERT_FILE", "Ssl_Cert_Dir"} {
		if _, err := mergeEnv(nil, []string{k + "=0"}, "linux"); err == nil {
			t.Errorf("%s accepted", k)
		}
	}
}
