package scancmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goEnginesMod = "module example.com/t\n\ngo 1.21\n"

// goEnginesSrc has a staticcheck SA4017 (pure call result ignored) and a gosec G401 (md5).
const goEnginesSrc = `package t

import (
	"crypto/md5"
	"strings"
)

func Sum(b []byte) [16]byte {
	return md5.Sum(b)
}

func Upper(s string) string {
	strings.ToUpper(s)
	return s
}
`

func TestAdaptersRegistered(t *testing.T) {
	got, err := selectEngines([]string{"staticcheck", "gosec"}, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("got=%v err=%v", got, err)
	}
}

func TestGoEnginesRealScan(t *testing.T) {
	if !realEnginesEnabled() {
		t.Skip("set GATELO_ENGINE_TESTS=1 to download and run the pinned Go engines")
	}
	t.Setenv("GATELO_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	root := t.TempDir()
	write(t, root, "go.mod", goEnginesMod)
	write(t, root, "t.go", goEnginesSrc)
	code, out, errs := scan("--local", "--root", root, "--engine", "staticcheck", "--engine", "gosec", "--out", "o.sarif")
	t.Logf("code=%d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	if code == 2 {
		t.Fatal("scan failed")
	}
	for _, e := range []string{"staticcheck", "gosec"} {
		if !strings.Contains(errs, "engine "+e+" version=") {
			t.Errorf("no run line for %s", e)
		}
	}
	if strings.Contains(errs, "status=failed") {
		t.Error("an engine failed")
	}
	sarifOut := readFile(t, filepath.Join(root, "o.sarif"))
	for _, rule := range []string{"SA4017", "G401"} {
		if !strings.Contains(sarifOut, rule) {
			t.Errorf("rule %s missing from SARIF", rule)
		}
	}
	for _, e := range []string{"staticcheck", "gosec"} {
		if strings.Contains(out, "Coverage "+e+":") && strings.Contains(out, "Coverage "+e+": ?") {
			t.Errorf("coverage for %s incomplete: %s", e, out)
		}
	}
}

func TestGoEnginesRealGoWork(t *testing.T) {
	if !realEnginesEnabled() {
		t.Skip("set GATELO_ENGINE_TESTS=1 to download and run the pinned Go engines")
	}
	t.Setenv("GATELO_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	root := t.TempDir()
	write(t, root, "go.mod", goEnginesMod)
	write(t, root, "t.go", goEnginesSrc)
	write(t, root, "go.work", "go 1.21\n\nuse .\n")
	code, out, errs := scan("--local", "--root", root, "--engine", "staticcheck", "--engine", "gosec")
	t.Logf("code=%d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	if code == 0 {
		t.Fatal("go.work must fail the run")
	}
	if !strings.Contains(out+errs, "go.work workspaces unsupported") {
		t.Errorf("go.work message missing: %s %s", out, errs)
	}
}

func realEnginesEnabled() bool { return os.Getenv("GATELO_ENGINE_TESTS") == "1" }

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
