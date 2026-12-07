package sarif

import (
	"bytes"
	"reflect"
	"testing"

	"gatelo/internal/scanner/model"
)

func TestRoundTripEngineAndHashProperties(t *testing.T) {
	in := model.Finding{
		EngineID:        "semgrep",
		EngineRuleID:    "go.lang.sql-injection",
		CanonicalRuleID: "GATELO-SQLI-001",
		Location:        model.Location{Path: "pkg/db/query.go", StartLine: 12, StartColumn: 3, EndLine: 12, EndColumn: 40},
		LineHash:        "lh:3f2a9c",
		BlockHash:       "bh:77d1e0",
		Fingerprints:    map[string]string{"primaryLocationLineHash": "abc123:1", "other/v1": "xyz"},
		Message:         "tainted query",
		Severity:        model.SeverityMajor,
	}
	var buf bytes.Buffer
	if err := Write(&buf, Tool{Name: "semgrep"}, []model.Finding{in}); err != nil {
		t.Fatal(err)
	}
	res, err := Parse(&buf, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(res.Findings))
	}
	got := res.Findings[0]
	if got.EngineID != in.EngineID {
		t.Errorf("EngineID = %q, want %q", got.EngineID, in.EngineID)
	}
	if got.CanonicalRuleID != in.CanonicalRuleID {
		t.Errorf("CanonicalRuleID = %q, want %q", got.CanonicalRuleID, in.CanonicalRuleID)
	}
	if got.LineHash != in.LineHash {
		t.Errorf("LineHash = %q, want %q", got.LineHash, in.LineHash)
	}
	if got.BlockHash != in.BlockHash {
		t.Errorf("BlockHash = %q, want %q", got.BlockHash, in.BlockHash)
	}
	if !reflect.DeepEqual(got.Fingerprints, in.Fingerprints) {
		t.Errorf("Fingerprints = %v, want %v", got.Fingerprints, in.Fingerprints)
	}
}

func TestRoundTripLogicalLocation(t *testing.T) {
	in := []model.Finding{
		{EngineID: "trivy", EngineRuleID: "CVE-2024-0001", Message: "m", Severity: model.SeverityMajor,
			Location: model.Location{Logical: "lodash@4.17.20"}},
		{EngineID: "trivy", EngineRuleID: "CVE-2024-0002", Message: "m", Severity: model.SeverityMajor,
			Location: model.Location{Path: "package-lock.json", StartLine: 3, EndLine: 3, Logical: "express@4.17.1"}},
	}
	var buf bytes.Buffer
	if err := Write(&buf, Tool{Name: "trivy"}, in); err != nil {
		t.Fatal(err)
	}
	res, err := Parse(&buf, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(res.Findings))
	}
	got := map[string]model.Location{}
	for _, f := range res.Findings {
		got[f.EngineRuleID] = f.Location
	}
	for _, f := range in {
		if got[f.EngineRuleID] != f.Location {
			t.Errorf("%s: location = %+v, want %+v", f.EngineRuleID, got[f.EngineRuleID], f.Location)
		}
	}
}
