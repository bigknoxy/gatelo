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
