package scancmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/gateresult"
)

const resultConfig = "version: 1\ngate:\n  conditions:\n    - metric: new_findings\n      min_severity: major\n      op: gt\n      threshold: 0\n    - metric: new_line_coverage\n      op: lt\n      threshold: 80\n"

func readResult(t *testing.T, path string) gateresult.Result {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := gateresult.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestResultFileWrittenWhenGateFails(t *testing.T) {
	root, base := testRepo(t)
	git(t, root, "add", "src.go")
	git(t, root, "commit", "-m", "change source")
	write(t, root, "gatelo.yml", resultConfig)
	write(t, root, "input.sarif", fixtureSARIFResults("tool", findingSpec{"R1", 2, false}, findingSpec{"R2", 1, false}, findingSpec{"R3", 2, true}))
	write(t, root, "r.json", "")
	var out, errb bytes.Buffer
	code := Run([]string{"--local", "--root", root, "--base", base, "--sarif", "input.sarif", "--result", "r.json"}, &out, &errb)
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errb.String())
	}
	r := readResult(t, filepath.Join(root, "r.json"))
	if r.Status != "failed" || len(r.Conditions) != 2 {
		t.Fatalf("result = %+v", r)
	}
	c := r.Conditions[0]
	if c.Metric != "new_findings" || c.MinSeverity != "major" || c.Op != "gt" || c.Threshold != 0 || c.Value != 1 || c.Status != "failed" || c.Detail == "" {
		t.Errorf("condition = %+v", c)
	}
	if r.Conditions[1].Status != "no_data" {
		t.Errorf("coverage condition = %+v", r.Conditions[1])
	}
	if len(r.HeadSHA) != 40 || r.Version == "" {
		t.Errorf("head %q version %q", r.HeadSHA, r.Version)
	}
	if want := (gateresult.Counts{Findings: 3, NewFindings: 1, Suppressed: 1}); r.Counts != want {
		t.Errorf("counts = %+v", r.Counts)
	}
	left, _ := filepath.Glob(filepath.Join(root, ".gatelo-result-*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// A failed scan must not leave an earlier verdict for decorate to post, and
// must not delete a file that is not a gate result.
func TestResultFileOnScanError(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "input.sarif", fixtureSARIFResults("tool"))
	var out, errb bytes.Buffer
	args := func(result, sarifFile string) []string {
		return []string{"--local", "--root", root, "--sarif", sarifFile, "--result", result}
	}
	if code := Run(args("r.json", "input.sarif"), &out, &errb); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errb.String())
	}
	if code := Run(args("r.json", "missing.sarif"), &out, &errb); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(root, "r.json")); !os.IsNotExist(err) {
		t.Errorf("stale result left: %v", err)
	}
	write(t, root, "keep.txt", "keep")
	if code := Run(args("keep.txt", "missing.sarif"), &out, &errb); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if b, err := os.ReadFile(filepath.Join(root, "keep.txt")); err != nil || string(b) != "keep" {
		t.Errorf("unrelated file changed: %q %v", b, err)
	}
	if code := Run(append(args("u.json", "input.sarif"), "extra"), &out, &errb); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(root, "u.json")); !os.IsNotExist(err) {
		t.Errorf("result written on usage error: %v", err)
	}
	if code := Run(args(".", "input.sarif"), &out, &errb); code != 2 {
		t.Errorf("unwritable result: code=%d", code)
	}
}

// Decorate posts only a result that names the commit that was scanned, so scan
// records it with or without --base.
func TestResultRecordsScannedHead(t *testing.T) {
	root, base := testRepo(t)
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	plain := t.TempDir()
	for dir, want := range map[string]string{root: base, filepath.Join(root, "sub"): base, plain: ""} {
		write(t, dir, "input.sarif", fixtureSARIFResults("tool"))
		var out, errb bytes.Buffer
		if code := Run([]string{"--local", "--root", dir, "--sarif", "input.sarif", "--result", "r.json"}, &out, &errb); code != 0 {
			t.Fatalf("code=%d stderr=%s", code, errb.String())
		}
		if got := readResult(t, filepath.Join(dir, "r.json")).HeadSHA; got != want {
			t.Errorf("%s: head_sha = %q, want %q", dir, got, want)
		}
	}
	// A checkout that moved while it was scanned names no commit.
	if got := unmovedHead(root, base); got != base {
		t.Errorf("unmoved head = %q", got)
	}
	git(t, root, "commit", "--allow-empty", "-m", "moved")
	if got := unmovedHead(root, base); got != "" {
		t.Errorf("moved head = %q", got)
	}
}

// Scan runs next to untrusted code and engines, so it must not link the code
// that holds a platform token. Engine provisioning is its one use of HTTP.
func TestScanLinksNoDecorationCode(t *testing.T) {
	deps, err := exec.Command("go", "list", "-deps", "-f", `{{.ImportPath}}|{{join .Imports " "}}`, ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(deps)), "\n") {
		pkg, imports, _ := strings.Cut(line, "|")
		if strings.HasPrefix(pkg, "gatelo/internal/decorate") || strings.HasPrefix(pkg, "gatelo/internal/tracker") {
			t.Errorf("scan depends on %s", pkg)
		}
		if strings.HasPrefix(pkg, "gatelo/") && pkg != "gatelo/internal/scanner/engines" {
			for _, i := range strings.Fields(imports) {
				if i == "net/http" {
					t.Errorf("%s imports net/http", pkg)
				}
			}
		}
	}
}
