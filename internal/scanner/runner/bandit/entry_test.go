package bandit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runEntry(t *testing.T, install string) (string, error) {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	script := filepath.Join(t.TempDir(), "entry.py")
	if err := os.WriteFile(script, entryScript, 0o400); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-S", "-B", script)
	cmd.Env = []string{"GATELO_ENGINE_DIR=" + install}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestEntryFailsWhenSiteDirMissing(t *testing.T) {
	out, err := runEntry(t, t.TempDir())
	if err == nil {
		t.Fatalf("missing site dir must exit nonzero: %s", out)
	}
	if !strings.Contains(out, "gatelo:") {
		t.Fatalf("want a gatelo message, got %q", out)
	}
}

func TestEntryAppendsSiteToSysPath(t *testing.T) {
	install := t.TempDir()
	pkg := filepath.Join(install, "site", "bandit", "cli")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(install, "site", "bandit", "__init__.py"), filepath.Join(pkg, "__init__.py")} {
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stub := "import sys\ndef main():\n    print('LAST=' + sys.path[-1])\n    return 0\n"
	if err := os.WriteFile(filepath.Join(pkg, "main.py"), []byte(stub), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := runEntry(t, install)
	if err != nil {
		t.Fatalf("entry failed: %v: %s", err, out)
	}
	want := "LAST=" + filepath.Join(install, "site")
	if !strings.Contains(out, want) {
		t.Fatalf("site must be last on sys.path; want %q in %q", want, out)
	}
}
