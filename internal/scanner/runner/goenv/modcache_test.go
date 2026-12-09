package goenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/runner"
)

func TestModCacheUnset(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	got, err := ModCache(t.TempDir())
	if err != nil {
		t.Fatalf("ModCache() error = %v, want nil", err)
	}
	if got != "" {
		t.Fatalf("ModCache() = %q, want empty string", got)
	}
}

func TestModCacheRelative(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "rel/dir")
	_, err := ModCache(t.TempDir())
	if err == nil {
		t.Fatal("ModCache() error = nil, want error for relative path")
	}
	if !strings.HasPrefix(err.Error(), "goenv:") {
		t.Fatalf("ModCache() error = %q, want prefix goenv:", err)
	}
	if !strings.Contains(err.Error(), "GATELO_GOMODCACHE") {
		t.Fatalf("ModCache() error = %q, want it to mention GATELO_GOMODCACHE", err)
	}
}

func TestModCacheUnclean(t *testing.T) {
	unclean := filepath.Join("/a", "..", "b")
	t.Setenv("GATELO_GOMODCACHE", unclean)
	_, err := ModCache(t.TempDir())
	if err == nil {
		t.Fatal("ModCache() error = nil, want error for unclean path")
	}
}

func TestModCacheListSeparator(t *testing.T) {
	sep := string(filepath.ListSeparator)
	t.Setenv("GATELO_GOMODCACHE", "/abs"+sep+"x")
	_, err := ModCache(t.TempDir())
	if err == nil {
		t.Fatal("ModCache() error = nil, want error for list separator")
	}
}

func TestModCacheNonexistent(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "does-not-exist")
	t.Setenv("GATELO_GOMODCACHE", missing)
	_, err := ModCache(root)
	if err == nil {
		t.Fatal("ModCache() error = nil, want error for nonexistent dir")
	}
}

func TestModCacheRegularFile(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, "afile")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATELO_GOMODCACHE", f)
	_, err := ModCache(root)
	if err == nil {
		t.Fatal("ModCache() error = nil, want error for regular file")
	}
}

func TestModCacheInsideRoot(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "modcache")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATELO_GOMODCACHE", inside)
	_, err := ModCache(root)
	if err == nil {
		t.Fatal("ModCache() error = nil, want error for dir inside root")
	}
	if !strings.Contains(err.Error(), "inside the scanned tree") {
		t.Fatalf("ModCache() error = %q, want it to mention inside the scanned tree", err)
	}
}

func TestModCacheOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	t.Setenv("GATELO_GOMODCACHE", outside)
	got, err := ModCache(root)
	if err != nil {
		t.Fatalf("ModCache() error = %v, want nil", err)
	}
	if got != outside {
		t.Fatalf("ModCache() = %q, want it returned unchanged %q", got, outside)
	}
}

func TestModCacheSymlinkOutsideToInside(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "real")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	link := filepath.Join(outside, "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	t.Setenv("GATELO_GOMODCACHE", link)
	_, err := ModCache(root)
	if err == nil {
		t.Fatal("ModCache() error = nil, want error for symlink resolving inside root")
	}
	if !strings.Contains(err.Error(), "inside the scanned tree") {
		t.Fatalf("ModCache() error = %q, want it to mention inside the scanned tree", err)
	}
}

func TestEnvModCacheValid(t *testing.T) {
	in := runner.EnvInput{
		Dir:      t.TempDir(),
		Runtimes: map[string]string{"go": filepath.Join(t.TempDir(), "go")},
	}
	modCache := t.TempDir()
	got, err := Env(in, "readonly", modCache)
	if err != nil {
		t.Fatalf("Env() error = %v, want success", err)
	}
	if !containsEntry(got, "GOMODCACHE="+modCache) {
		t.Fatalf("Env() = %#v, want GOMODCACHE=%q", got, modCache)
	}
}

func TestEnvModCacheRelative(t *testing.T) {
	in := runner.EnvInput{
		Dir:      t.TempDir(),
		Runtimes: map[string]string{"go": filepath.Join(t.TempDir(), "go")},
	}
	_, err := Env(in, "readonly", "rel/cache")
	if err == nil {
		t.Fatal("Env() error = nil, want error for relative modCache")
	}
}

func TestEnvHomeEntries(t *testing.T) {
	in := runner.EnvInput{
		Dir:      t.TempDir(),
		Runtimes: map[string]string{"go": filepath.Join(t.TempDir(), "go")},
	}
	got, err := Env(in, "readonly", "")
	if err != nil {
		t.Fatalf("Env() error = %v, want success", err)
	}
	wantEntries := []string{
		"HOME=" + filepath.Join(in.Dir, "home"),
		"XDG_CACHE_HOME=" + filepath.Join(in.Dir, "xdgcache"),
		"LocalAppData=" + filepath.Join(in.Dir, "localappdata"),
		"AppData=" + filepath.Join(in.Dir, "appdata"),
	}
	for _, e := range wantEntries {
		if !containsEntry(got, e) {
			t.Fatalf("Env() = %#v, want it to contain %q", got, e)
		}
	}
}
