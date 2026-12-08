package tracker

import (
	"testing"

	"gatelo/internal/scanner/model"
)

func base() model.Finding {
	return model.Finding{
		EngineID:        "ruff",
		EngineRuleID:    "E501",
		CanonicalRuleID: "style.line-length",
		Location:        model.Location{Path: "pkg/a.py", StartLine: 10},
		LineHash:        "lh1",
		BlockHash:       "bh1",
	}
}

func TestKeyStableAcrossLineMoveAndRuns(t *testing.T) {
	a, b := base(), base()
	b.Location.StartLine = 99
	b.Location.EndLine = 100
	if Key(a) != Key(b) {
		t.Fatal("key changed when line moved")
	}
	if k1, k2 := Key(a), Key(a); k1 != k2 || len(k1) != 64 {
		t.Fatal("key not repeatable or not sha256 hex")
	}
}

func TestKeyGolden(t *testing.T) {
	const want = "462b0f5f58d6f2bc4fa3eafd0c86b9bfe8c3dd40db52071d8b1dcebb390ea608"
	if got := Key(base()); got != want {
		t.Fatalf("Key = %s, want %s", got, want)
	}
}

func TestKeyChanges(t *testing.T) {
	a := base()
	for name, mut := range map[string]func(*model.Finding){
		"path":   func(f *model.Finding) { f.Location.Path = "pkg/b.py" },
		"rule":   func(f *model.Finding) { f.CanonicalRuleID = "other" },
		"engine": func(f *model.Finding) { f.EngineID = "pylint" },
		"line":   func(f *model.Finding) { f.LineHash = "lh2" },
	} {
		b := base()
		mut(&b)
		if Key(a) == Key(b) {
			t.Errorf("key did not change with %s", name)
		}
	}
}

func TestKeyRuleFallbackAndPathNorm(t *testing.T) {
	a, b := base(), base()
	a.CanonicalRuleID = ""
	b.CanonicalRuleID = "E501"
	if Key(a) != Key(b) {
		t.Error("empty canonical rule should fall back to engine rule")
	}
	c := base()
	c.Location.Path = "./pkg//a.py"
	if Key(c) != Key(base()) {
		t.Error("path not normalised")
	}
}

func TestKeyIdentityOrder(t *testing.T) {
	fp := base()
	fp.Fingerprints = map[string]string{"x": "1", "a": "2"}
	// Fingerprint wins over hashes.
	other := fp
	other.LineHash, other.BlockHash = "zzz", "yyy"
	if Key(fp) != Key(other) {
		t.Error("hashes should be ignored when fingerprints exist")
	}
	// Map order does not matter; value does.
	diff := fp
	diff.Fingerprints = map[string]string{"x": "1", "a": "3"}
	if Key(fp) == Key(diff) {
		t.Error("fingerprint value ignored")
	}
	// LineHash wins over BlockHash.
	l1, l2 := base(), base()
	l2.BlockHash = "different"
	if Key(l1) != Key(l2) {
		t.Error("block hash should be ignored when line hash exists")
	}
	// BlockHash used when LineHash absent.
	b1, b2 := base(), base()
	b1.LineHash, b2.LineHash = "", ""
	b2.BlockHash = "different"
	if Key(b1) == Key(b2) {
		t.Error("block hash ignored as last fallback")
	}
	// Different identity kinds with the same text do not collide.
	f1, f2 := base(), base()
	f1.LineHash, f1.BlockHash = "v", ""
	f2.LineHash, f2.BlockHash = "", "v"
	if Key(f1) == Key(f2) {
		t.Error("line and block identity collide")
	}
}

func TestKeyFieldBoundaries(t *testing.T) {
	a, b := base(), base()
	a.EngineID, a.CanonicalRuleID = "ab", "c"
	b.EngineID, b.CanonicalRuleID = "a", "bc"
	if Key(a) == Key(b) {
		t.Error("engine/rule boundary ambiguity")
	}
	c, d := base(), base()
	c.Location.Path, c.LineHash = "a", "bc"
	d.Location.Path, d.LineHash = "ab", "c"
	if Key(c) == Key(d) {
		t.Error("path/identity boundary ambiguity")
	}
}

func TestKeyLogicalLocation(t *testing.T) {
	trivy := func(logical string) model.Finding {
		return model.Finding{EngineID: "trivy", EngineRuleID: "CVE-2024-0001",
			Location: model.Location{Logical: logical}}
	}
	a, b := trivy("lodash@4.17.20"), trivy("express@4.17.1")
	if Key(a) == Key(b) {
		t.Fatal("different logical locations share a key")
	}
	if Key(a) != Key(trivy("lodash@4.17.20")) {
		t.Fatal("key not stable")
	}
	if Key(trivy("")) == Key(a) {
		t.Fatal("logical location did not change the key")
	}
	// Existing keys are untouched: the golden value of TestKeyGolden still holds.
	if got := Key(base()); got != "462b0f5f58d6f2bc4fa3eafd0c86b9bfe8c3dd40db52071d8b1dcebb390ea608" {
		t.Fatalf("file-based key changed: %s", got)
	}
}
