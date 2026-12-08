package scancmd

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// A commit that only deletes lines from bundle.pfx must still make a
// path-only finding on that file new, while a finding on a line that was not
// touched stays out of the new-code set.
func TestDeletionOnlyPathFindingIsNewAndRetainedLineIsNot(t *testing.T) {
	isolateGit(t)
	root := t.TempDir()
	git(t, root, "init")
	git(t, root, "config", "user.email", "test@example.invalid")
	git(t, root, "config", "user.name", "Test")
	write(t, root, "bundle.pfx", "removed-secret\nretained-line\n")
	base := commitTree(t, root, "base")
	write(t, root, "bundle.pfx", "retained-line\n")
	commitTree(t, root, "delete only")

	aux := t.TempDir()
	write(t, aux, "gatelo.yml", "version: 1\ngate:\n  conditions:\n    - metric: new_findings\n      min_severity: major\n      op: gt\n      threshold: 0\n")
	write(t, aux, "input.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[`+
		`{"ruleId":"pkcs12-file","level":"error","message":{"text":"pkcs12-file has detected secret for file bundle.pfx."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"bundle.pfx"}}}]},`+
		`{"ruleId":"leak","level":"error","message":{"text":"problem"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"bundle.pfx"},"region":{"startLine":1}}}]}`+
		`]}]}`)
	var out, errb bytes.Buffer
	code := Run([]string{"--local", "--root", root, "--base", base,
		"--sarif", filepath.Join(aux, "input.sarif"),
		"--config", filepath.Join(aux, "gatelo.yml")}, &out, &errb)
	if code != 1 {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	for _, want := range []string{"New-code findings: 1\n", "Quality gate: FAILED"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
}
