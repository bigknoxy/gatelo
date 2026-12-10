package dedup

import (
	"testing"

	"gatelo/internal/scanner/model"
)

// Merging must not lose that a duplicate was a secret or security finding.
func TestDedupKeepsSensitivity(t *testing.T) {
	at := model.Location{Path: "a.go", StartLine: 1}
	kept, _ := Dedup([]model.Finding{
		{EngineID: "ruff", CanonicalRuleID: "c", Location: at},
		{EngineID: "gitleaks", CanonicalRuleID: "c", Location: at},
	}, []string{"ruff"})
	if len(kept) != 1 || !kept[0].IsSecret() || !kept[0].IsSecurity() {
		t.Fatalf("kept = %+v", kept)
	}
	kept, _ = Dedup([]model.Finding{
		{EngineID: "ruff", CanonicalRuleID: "c", Location: at},
		{EngineID: "gosec", CanonicalRuleID: "c", Location: at},
	}, []string{"ruff"})
	if len(kept) != 1 || kept[0].IsSecret() || !kept[0].IsSecurity() {
		t.Fatalf("kept = %+v", kept)
	}
}
