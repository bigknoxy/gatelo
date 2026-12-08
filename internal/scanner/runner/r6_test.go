package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

const engineSeveritySARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"R","properties":{"severity":"high"}}]}},"results":[{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"f.txt"},"region":{"startLine":1}}}]}]}]}`

type engineSeverityAdapter struct {
	fake
	mapFinding func(model.Finding, sarif.Origin) (model.Severity, error)
}

func (a engineSeverityAdapter) EngineSeverity(f model.Finding, o sarif.Origin) (model.Severity, error) {
	return a.mapFinding(f, o)
}

type dualSeverityAdapter struct{ engineSeverityAdapter }

func (dualSeverityAdapter) Severity(model.Finding) model.Severity { return model.SeverityInfo }

func runWithEngineMapper(t *testing.T, a Adapter) Result {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), a, script(t, emit(engineSeveritySARIF)), root, Options{})
}

func TestEngineSeverityMapperRejectsBothHooks(t *testing.T) {
	a := dualSeverityAdapter{engineSeverityAdapter{mapFinding: func(model.Finding, sarif.Origin) (model.Severity, error) {
		return model.SeverityMajor, nil
	}}}
	r := runWithEngineMapper(t, a)
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "adapter implements two severity hooks") {
		t.Fatalf("%+v", r)
	}
}

func TestEngineSeverityMapperErrorFailsRun(t *testing.T) {
	a := engineSeverityAdapter{mapFinding: func(model.Finding, sarif.Origin) (model.Severity, error) {
		return model.SeverityMajor, errors.New("mapping failed")
	}}
	r := runWithEngineMapper(t, a)
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "mapping failed") {
		t.Fatalf("%+v", r)
	}
}

func TestEngineSeverityMapperRejectsInvalidSeverity(t *testing.T) {
	a := engineSeverityAdapter{mapFinding: func(model.Finding, sarif.Origin) (model.Severity, error) {
		return model.Severity("unknown"), nil
	}}
	r := runWithEngineMapper(t, a)
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "invalid severity") {
		t.Fatalf("%+v", r)
	}
}

func TestEngineSeverityMapperReceivesRuleProperties(t *testing.T) {
	called := false
	a := engineSeverityAdapter{mapFinding: func(_ model.Finding, o sarif.Origin) (model.Severity, error) {
		called = true
		if got := string(o.RuleProperties["severity"]); got != `"high"` {
			t.Fatalf("rule severity property = %s", got)
		}
		return model.SeverityMajor, nil
	}}
	r := runWithEngineMapper(t, a)
	if !called || r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("called=%v result=%+v", called, r)
	}
}

func TestEngineSeverityMapperAppliesSeverity(t *testing.T) {
	a := engineSeverityAdapter{mapFinding: func(model.Finding, sarif.Origin) (model.Severity, error) {
		return model.SeverityBlocker, nil
	}}
	r := runWithEngineMapper(t, a)
	if r.Status != StatusOK || len(r.Findings) != 1 || r.Findings[0].Severity != model.SeverityBlocker {
		t.Fatalf("%+v", r)
	}
}

func TestValidateOriginAlignment(t *testing.T) {
	if err := validateOriginAlignment(nil, []sarif.Origin{{}}); err == nil || !strings.Contains(err.Error(), "origin(s) for") {
		t.Fatalf("expected alignment error, got %v", err)
	}
}
