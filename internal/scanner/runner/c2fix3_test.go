package runner

import (
	"path/filepath"
	"strings"
	"testing"
)

// Results held only in an external property file are not read, so the run
// must fail rather than report success with no findings.
func TestC2Fix3ExternalResultsFail(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"externalPropertyFileReferences":{"results":[{"guid":"00000000-0000-0000-0000-000000000001"}]}}]}`
	r := r2Run(t, fake{}, root, doc, Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Reason, "externalPropertyFileReferences") || !strings.Contains(r.Reason, "not supported") {
		t.Fatal(r.Reason)
	}
}
