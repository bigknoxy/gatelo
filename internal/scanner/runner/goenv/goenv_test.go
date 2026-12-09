package goenv

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gatelo/internal/scanner/runner"
)

func TestEnv(t *testing.T) {
	in := runner.EnvInput{
		Dir:      t.TempDir(),
		Runtimes: map[string]string{"go": filepath.Join(t.TempDir(), "go")},
	}
	got, err := Env(in, "vendor", "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GOTOOLCHAIN=local",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GOVCS=*:off",
		"GOENV=off",
		"GOWORK=off",
		"GOTELEMETRY=off",
		"CGO_ENABLED=0",
		"GOFLAGS=-mod=vendor",
		"GOCACHE=" + filepath.Join(in.Dir, "gocache"),
		"GOPATH=" + filepath.Join(in.Dir, "gopath"),
		"GOMODCACHE=" + filepath.Join(in.Dir, "gopath", "pkg", "mod"),
		"HOME=" + filepath.Join(in.Dir, "home"),
		"XDG_CACHE_HOME=" + filepath.Join(in.Dir, "xdgcache"),
		"LocalAppData=" + filepath.Join(in.Dir, "localappdata"),
		"AppData=" + filepath.Join(in.Dir, "appdata"),
		"PATH=" + filepath.Join(in.Runtimes["go"], "go", "bin"),
		"GOROOT=" + filepath.Join(in.Runtimes["go"], "go"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Env() = %#v, want %#v", got, want)
	}
}

func TestEnvReadonly(t *testing.T) {
	in := runner.EnvInput{
		Dir:      t.TempDir(),
		Runtimes: map[string]string{"go": filepath.Join(t.TempDir(), "go")},
	}
	got, err := Env(in, "readonly", "")
	if err != nil {
		t.Fatalf("Env() error = %v", err)
	}
	if !containsEntry(got, "GOFLAGS=-mod=readonly") {
		t.Fatalf("Env() = %#v, want GOFLAGS=-mod=readonly", got)
	}
}

func containsEntry(env []string, entry string) bool {
	for _, e := range env {
		if e == entry {
			return true
		}
	}
	return false
}

func TestEnvErrors(t *testing.T) {
	dir := t.TempDir()
	goRoot := filepath.Join(t.TempDir(), "go")
	sep := string(filepath.ListSeparator)
	tests := []struct {
		name    string
		in      runner.EnvInput
		modMode string
		wantErr string
	}{
		{name: "missing runtime", in: runner.EnvInput{Dir: dir}, modMode: "readonly", wantErr: "must be present and absolute"},
		{name: "empty runtime", in: runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": ""}}, modMode: "readonly", wantErr: "must be present and absolute"},
		{name: "relative runtime", in: runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": "go"}}, modMode: "readonly", wantErr: "must be present and absolute"},
		{name: "list separator in goRoot", in: runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": goRoot + sep + "x"}}, modMode: "readonly", wantErr: "list separator, NUL or newline"},
		{name: "newline in goRoot", in: runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": goRoot + "\n"}}, modMode: "readonly", wantErr: "list separator, NUL or newline"},
		{name: "unclean goRoot", in: runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": goRoot + string(filepath.Separator) + "l" + string(filepath.Separator) + ".." + string(filepath.Separator) + "go"}}, modMode: "readonly", wantErr: "must be clean"},
		{name: "empty dir", in: runner.EnvInput{Runtimes: map[string]string{"go": goRoot}}, modMode: "readonly", wantErr: "must be absolute"},
		{name: "relative dir", in: runner.EnvInput{Dir: "run", Runtimes: map[string]string{"go": goRoot}}, modMode: "readonly", wantErr: "must be absolute"},
		{name: "list separator in dir", in: runner.EnvInput{Dir: dir + sep + "b", Runtimes: map[string]string{"go": goRoot}}, modMode: "readonly", wantErr: "list separator, NUL or newline"},
		{name: "invalid mod mode", in: runner.EnvInput{Dir: dir, Runtimes: map[string]string{"go": goRoot}}, modMode: "mod", wantErr: "invalid Go module mode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Env(tt.in, tt.modMode, "")
			if err == nil {
				t.Fatal("Env() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Env() error = %q, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestModMode(t *testing.T) {
	t.Run("regular modules file", func(t *testing.T) {
		root := t.TempDir()
		vendor := filepath.Join(root, "vendor")
		if err := os.Mkdir(vendor, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(vendor, "modules.txt"), []byte("# modules"), 0o644); err != nil {
			t.Fatal(err)
		}
		assertModMode(t, root, "vendor", nil)
	})
	t.Run("symlink modules file", func(t *testing.T) {
		root := t.TempDir()
		vendor := filepath.Join(root, "vendor")
		if err := os.Mkdir(vendor, 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, "target")
		if err := os.WriteFile(target, []byte("# modules"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(vendor, "modules.txt")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		assertModMode(t, root, "readonly", nil)
	})
	t.Run("symlink vendor directory outside root", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "modules.txt"), []byte("# modules"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "vendor")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		assertModMode(t, root, "readonly", nil)
	})
	t.Run("absent", func(t *testing.T) {
		assertModMode(t, t.TempDir(), "readonly", nil)
	})
	t.Run("vendor is file", func(t *testing.T) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "vendor"), []byte("not a directory"), 0o644); err != nil {
			t.Fatal(err)
		}
		assertModMode(t, root, "readonly", nil)
	})
}

func assertModMode(t *testing.T, root, want string, wantErr error) {
	t.Helper()
	got, err := ModMode(root)
	if wantErr != nil && err == nil {
		t.Fatalf("ModMode() error = nil, want %v", wantErr)
	}
	if wantErr == nil && err != nil {
		t.Fatalf("ModMode() error = %v", err)
	}
	if got != want {
		t.Fatalf("ModMode() = %q, want %q", got, want)
	}
}
