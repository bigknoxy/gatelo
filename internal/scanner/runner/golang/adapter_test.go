package golang

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gatelo/internal/scanner/runner"
)

const modFile = "module m\n\ngo 1.27\n"

// runtimeDir returns a runtime dir whose go/VERSION holds version.
func runtimeDir(t *testing.T, version string) string {
	t.Helper()
	rt := t.TempDir()
	write(t, rt, map[string]string{"go/VERSION": version})
	return rt
}

func TestPrepareEnvRoundTrip(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": modFile, "a.go": "package m\n", "testdata/x.go": "package x\n"})
	dir := t.TempDir()
	t.Setenv("GATELO_GOMODCACHE", "")
	if err := Prepare(root, dir, nil); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"home", "xdgcache", "localappdata", "appdata"} {
		if fi, err := os.Stat(filepath.Join(dir, d)); err != nil || !fi.IsDir() {
			t.Errorf("%s not created: %v", d, err)
		}
	}
	rt := runtimeDir(t, "go1.27.5\n")
	env, err := Env(runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": rt}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"GOPROXY=off", "GOFLAGS=-mod=readonly", "GOROOT=" + filepath.Join(rt, "go"),
		"PATH=" + filepath.Join(rt, "go", "bin"), "GOMODCACHE=" + filepath.Join(dir, "gopath", "pkg", "mod"),
	} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %s: %v", want, env)
		}
	}
	cov, err := Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !cov.Known || !slices.Equal(cov.Analysed, []string{"a.go"}) ||
		!slices.Equal(cov.Skipped, []runner.SkippedFile{{Path: "testdata/x.go", Reason: "go-ignored-dir"}}) {
		t.Fatalf("%+v", cov)
	}
}

func TestPrepareVendorAndModCache(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": modFile, "a.go": "package m\n", "vendor/modules.txt": "# x\n"})
	cache := t.TempDir()
	t.Setenv("GATELO_GOMODCACHE", cache)
	dir := t.TempDir()
	if err := Prepare(root, dir, nil); err != nil {
		t.Fatal(err)
	}
	env, err := Env(runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": runtimeDir(t, "go1.27.5\n")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GOFLAGS=-mod=vendor", "GOMODCACHE=" + cache} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %s: %v", want, env)
		}
	}
}

func TestPrepareFails(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		link  [2]string // name, target
		cache string
		want  string
	}{
		{"no go.mod", map[string]string{"a.go": ""}, [2]string{}, "", "no go.mod"},
		{"go.work", map[string]string{"go.mod": modFile, "go.work": "go 1.27\n"}, [2]string{}, "", "go.work"},
		{"nested", map[string]string{"go.mod": modFile, "tools/go.mod": modFile}, [2]string{}, "", "tools/go.mod"},
		{"symlinked go file", map[string]string{"go.mod": modFile}, [2]string{"evil.go", "/etc/passwd"}, "", "evil.go"},
		{"symlinked go.sum", map[string]string{"go.mod": modFile, "a.go": ""}, [2]string{"go.sum", "/etc/hosts"}, "", "go.sum"},
		{"symlinked staticcheck.conf", map[string]string{"go.mod": modFile, "a.go": ""}, [2]string{"staticcheck.conf", "/etc/hosts"}, "", "staticcheck.conf"},
		{"symlinked upper-case go file", map[string]string{"go.mod": modFile}, [2]string{"EVIL.GO", "/etc/passwd"}, "", "EVIL.GO"},
		{"symlinked directory", map[string]string{"go.mod": modFile, "a.go": ""}, [2]string{"lnk", "/tmp"}, "", "symlinked directory unsupported: lnk"},
		{"relative modcache", map[string]string{"go.mod": modFile, "a.go": ""}, [2]string{}, "rel/dir", "GATELO_GOMODCACHE"},
		{"missing modcache", map[string]string{"go.mod": modFile, "a.go": ""}, [2]string{}, "/nonexistent/gatelo-cache", "GATELO_GOMODCACHE"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.link[0] != "" && runtime.GOOS == "windows" {
				t.Skip("symlinks")
			}
			root := t.TempDir()
			write(t, root, c.files)
			if c.link[0] != "" {
				if err := os.Symlink(c.link[1], filepath.Join(root, c.link[0])); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("GATELO_GOMODCACHE", c.cache)
			err := Prepare(root, t.TempDir(), nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestEnvFails(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.99\n", "a.go": "package m\n"})
	t.Setenv("GATELO_GOMODCACHE", "")
	dir := t.TempDir()
	if err := Prepare(root, dir, nil); err != nil {
		t.Fatal(err)
	}
	_, err := Env(runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": runtimeDir(t, "go1.27.5\n")}})
	if err == nil || !strings.Contains(err.Error(), "module requires go 1.99, gatelo pins go 1.27.5") {
		t.Fatalf("directive newer: %v", err)
	}

	// Missing and corrupt state files fail.
	in := runner.EnvInput{Dir: t.TempDir(), Runtimes: map[string]string{"go": runtimeDir(t, "go1.27.5\n")}}
	if _, err := Env(in); err == nil {
		t.Error("missing state accepted")
	}
	for _, body := range []string{"{", `{"mod_mode":"mod"}`, ""} {
		if err := os.WriteFile(filepath.Join(in.Dir, stateName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Env(in); err == nil {
			t.Errorf("corrupt state %q accepted", body)
		}
	}
	if _, err := Coverage(runner.Validation{Dir: t.TempDir()}); err == nil {
		t.Error("coverage without state accepted")
	}
}

func TestVerifyInventoryRejectsNewerToolchainDirective(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.99\n", "a.go": "package m\n"})
	dir := t.TempDir()
	if err := Prepare(root, dir, nil); err != nil {
		t.Fatal(err)
	}
	in := runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": runtimeDir(t, "go1.27.5\n")}}
	err := VerifyInventory(context.Background(), root, in)
	if err == nil || !strings.Contains(err.Error(), "module requires go 1.99") {
		t.Fatalf("got %v, want toolchain mismatch", err)
	}
}

func TestEnvNoRuntime(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": modFile, "a.go": "package m\n"})
	t.Setenv("GATELO_GOMODCACHE", "")
	dir := t.TempDir()
	if err := Prepare(root, dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Env(runner.EnvInput{Dir: dir}); err == nil {
		t.Fatal("no runtime accepted")
	}
}
