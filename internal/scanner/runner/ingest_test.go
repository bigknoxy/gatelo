package runner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ingestAdapter struct {
	validated bool
	failValid bool
	skip      []SkippedFile
}

func (ingestAdapter) Name() string                        { return "fake-ingest" }
func (ingestAdapter) Argv(exe, root, out string) []string { return []string{exe} }
func (ingestAdapter) Succeeded(int) bool                  { return true }

func (a *ingestAdapter) Validate(v Validation) ([]string, error) {
	a.validated = true
	if a.failValid {
		return nil, errors.New("bad evidence")
	}
	return []string{"validated " + filepath.Base(v.Dir)}, nil
}

func (a *ingestAdapter) Coverage(v Validation) (Coverage, error) {
	return Coverage{Known: true, Analysed: []string{"a.cs"}, Skipped: a.skip}, nil
}

const ingestSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"CA2100"}]}},
"invocations":[{"executionSuccessful":true}],
"results":[{"ruleId":"CA2100","level":"warning","message":{"text":"m"},
"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.cs"},"region":{"startLine":1}}}],
"suppressions":[{"kind":"inSource"}]}]}]}`

func ingestTree(t *testing.T) (root, sarifPath string) {
	t.Helper()
	root = t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.cs"), []byte("class A{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sarifPath = filepath.Join(t.TempDir(), "merged.sarif")
	if err := os.WriteFile(sarifPath, []byte(ingestSARIF), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, sarifPath
}

func TestIngestRunsTail(t *testing.T) {
	root, sp := ingestTree(t)
	a := &ingestAdapter{}
	res := Ingest(a, root, filepath.Dir(sp), sp, Options{Version: "9.9"})
	if res.Status != StatusOK {
		t.Fatalf("status %s reason %q", res.Status, res.Reason)
	}
	if !a.validated || res.Version != "9.9" || !res.Coverage.Known {
		t.Fatalf("validated=%v version=%q cov=%+v", a.validated, res.Version, res.Coverage)
	}
	if len(res.Findings) != 1 || res.Findings[0].Suppressed != nil {
		t.Fatalf("findings %+v", res.Findings)
	}
	if !strings.Contains(res.Findings[0].Message, "suppression ignored") {
		t.Fatalf("message %q", res.Findings[0].Message)
	}
	var sawSupp bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "suppressions") {
			sawSupp = true
		}
	}
	if !sawSupp {
		t.Fatalf("no suppression warning: %v", res.Warnings)
	}
}

func TestIngestValidationFailure(t *testing.T) {
	root, sp := ingestTree(t)
	res := Ingest(&ingestAdapter{failValid: true}, root, filepath.Dir(sp), sp, Options{})
	if res.Status != StatusFailed || !strings.Contains(res.Reason, "bad evidence") {
		t.Fatalf("%s %q", res.Status, res.Reason)
	}
}

func TestIngestPartial(t *testing.T) {
	root, sp := ingestTree(t)
	if err := os.WriteFile(filepath.Join(root, "b.cs"), []byte("class B{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := Ingest(&ingestAdapter{skip: []SkippedFile{{Path: "b.cs", Reason: "not-in-built-project"}}}, root, filepath.Dir(sp), sp, Options{})
	if res.Status != StatusOK || !res.Partial {
		t.Fatalf("%s partial=%v %q", res.Status, res.Partial, res.Reason)
	}
}

func TestIngestMissingSARIF(t *testing.T) {
	root, sp := ingestTree(t)
	res := Ingest(&ingestAdapter{}, root, filepath.Dir(sp), sp+".nope", Options{})
	if res.Status != StatusFailed {
		t.Fatalf("status %s", res.Status)
	}
}
