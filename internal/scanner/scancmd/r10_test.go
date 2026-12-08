package scancmd

import (
	"bytes"
	"strings"
	"testing"

	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/gitleaks"
)

type skippingAdapter struct {
	gitleaks.Adapter
	skipped []runner.SkippedFile
}

func (a skippingAdapter) Coverage(runner.Validation) (runner.Coverage, error) {
	return runner.Coverage{Skipped: a.skipped}, nil
}

func TestEngineSummarySaysPartial(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "src.go", "one\ntwo\n")
	fakeEngine(t, emit(leakSARIF))
	for _, skipped := range [][]runner.SkippedFile{nil, {{Path: "src.go", Reason: "extension"}}} {
		var errs bytes.Buffer
		findings, _, ok := runEngines([]runner.Adapter{skippingAdapter{skipped: skipped}}, root, &errs)
		if !ok || len(findings) != 1 {
			t.Fatal(ok, findings, errs.String())
		}
		partial := strings.Contains(errs.String(), "gatelo scan: engine gitleaks analysis partial\n")
		warned := strings.Contains(errs.String(), "warning: gitleaks: skipped 1 file(s) (extension: 1): src.go\n")
		if partial != (skipped != nil) || warned != (skipped != nil) {
			t.Errorf("skipped=%v stderr: %s", skipped, errs.String())
		}
	}
}
