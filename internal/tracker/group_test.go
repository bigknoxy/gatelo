package tracker

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/model"
)

func ff(engine, rule, path string, line int, sev model.Severity) model.Finding {
	return model.Finding{EngineID: engine, EngineRuleID: rule, Severity: sev,
		Location: model.Location{Path: path, StartLine: line}, LineHash: fmt.Sprint(engine, rule, line)}
}

func byKind(gs []Group, kind string) []Group {
	var out []Group
	for _, g := range gs {
		if g.Kind == kind {
			out = append(out, g)
		}
	}
	return out
}

func TestGroupRootCauseKinds(t *testing.T) {
	in := []model.Finding{
		ff("ruff", "E501", "b.py", 9, model.SeverityMinor),
		ff("ruff", "E501", "a.py", 20, model.SeverityMajor),
		ff("ruff", "E501", "a.py", 3, model.SeverityInfo),
		ff("ruff", "F401", "a.py", 1, model.SeverityMinor),
		ff("trivy", "CVE-2024-1", "go.mod", 0, model.SeverityCritical),
		ff("trivy", "CVE-2024-1", "go.mod", 0, model.SeverityMajor),
		ff("trivy", "CVE-2024-1", "sub/go.mod", 0, model.SeverityMajor),
		ff("gitleaks", "aws-key", "env.txt", 4, model.SeverityCritical),
		ff("gitleaks", "aws-key", "env.txt", 8, model.SeverityCritical),
		ff("gitleaks", "aws-key", "other.txt", 8, model.SeverityCritical),
	}
	gs := GroupFindings(in, config.GroupRootCause, nil)
	if len(gs) != 6 {
		t.Fatalf("groups = %d, want 6: %+v", len(gs), gs)
	}
	rules := byKind(gs, KindRule)
	if len(rules) != 2 {
		t.Fatalf("rule groups = %d", len(rules))
	}
	for _, g := range rules {
		if g.RuleID == "E501" {
			want := []Location{{"a.py", 3}, {"a.py", 20}, {"b.py", 9}}
			if g.Count != 3 || g.Severity != model.SeverityMajor || !reflect.DeepEqual(g.Locations, want) {
				t.Errorf("E501 group = %+v", g)
			}
		}
	}
	if cves := byKind(gs, KindCVE); len(cves) != 2 || cves[0].Count+cves[1].Count != 3 {
		t.Errorf("cve groups = %+v", cves)
	}
	secrets := byKind(gs, KindSecret)
	if len(secrets) != 2 {
		t.Fatalf("secret groups = %+v", secrets)
	}
	for _, g := range secrets {
		if len(g.Locations) != 0 {
			t.Errorf("secret group has locations: %+v", g)
		}
		if g.Path == "env.txt" && g.Count != 2 {
			t.Errorf("secret count = %d", g.Count)
		}
	}
}

func TestGroupByFinding(t *testing.T) {
	a, b := ff("ruff", "E501", "a.py", 3, ""), ff("ruff", "E501", "a.py", 9, "")
	b.LineHash = "other"
	gs := GroupFindings([]model.Finding{a, b}, config.GroupFinding, nil)
	if len(gs) != 2 || gs[0].Kind != KindFinding || gs[0].Count != 1 {
		t.Fatalf("groups = %+v", gs)
	}
	keys := map[string]bool{Key(a): true, Key(b): true}
	for _, g := range gs {
		if !keys[g.Key] {
			t.Errorf("key %s is not tracker.Key", g.Key)
		}
	}
}

func TestGroupKeyIgnoresLine(t *testing.T) {
	a := GroupFindings([]model.Finding{ff("ruff", "E501", "a.py", 3, "")}, config.GroupRootCause, nil)
	b := GroupFindings([]model.Finding{ff("ruff", "E501", "z.py", 90, "")}, config.GroupRootCause, nil)
	if a[0].Key != b[0].Key || len(a[0].Key) != 64 {
		t.Fatal("rule group key depends on location")
	}
}

func TestGroupDeterministicUnderShuffle(t *testing.T) {
	var in []model.Finding
	for i := 0; i < 40; i++ {
		in = append(in, ff("ruff", fmt.Sprintf("R%d", i%4), fmt.Sprintf("f%d.py", i%7), i, model.SeverityMinor))
		in = append(in, ff("gitleaks", "k", fmt.Sprintf("s%d", i%3), i, ""))
	}
	for _, by := range []string{config.GroupRootCause, config.GroupFinding} {
		want := GroupFindings(in, by, nil)
		for s := int64(0); s < 10; s++ {
			sh := append([]model.Finding(nil), in...)
			rand.New(rand.NewSource(s)).Shuffle(len(sh), func(i, j int) { sh[i], sh[j] = sh[j], sh[i] })
			if got := GroupFindings(sh, by, nil); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: order dependent output", by)
			}
		}
		for i := 1; i < len(want); i++ {
			if want[i-1].Key >= want[i].Key {
				t.Fatalf("%s: not sorted by key", by)
			}
		}
	}
}

func TestGroupTopFiveCap(t *testing.T) {
	var in []model.Finding
	for i := 10; i >= 1; i-- {
		in = append(in, ff("ruff", "E501", "a.py", i, ""))
	}
	g := GroupFindings(in, config.GroupRootCause, nil)[0]
	if g.Count != 10 || len(g.Locations) != 5 || g.Locations[0].Line != 1 || g.Locations[4].Line != 5 {
		t.Fatalf("group = %+v", g)
	}
}

func TestGroupExcludeEngines(t *testing.T) {
	in := []model.Finding{ff("ruff", "E501", "a.py", 1, ""), ff("gitleaks", "k", "a.py", 1, "")}
	gs := GroupFindings(in, config.GroupRootCause, []string{"gitleaks"})
	if len(gs) != 1 || gs[0].EngineID != "ruff" {
		t.Fatalf("groups = %+v", gs)
	}
	if len(GroupFindings(in, config.GroupFinding, []string{"ruff", "gitleaks"})) != 0 {
		t.Fatal("excluded engines leaked")
	}
}

func TestGroupCanarySecretAbsent(t *testing.T) {
	const canary = "CANARY-SECRET-123"
	for _, by := range []string{config.GroupRootCause, config.GroupFinding} {
		f := ff("gitleaks", "generic-api-key", "cfg/env.txt", 7, model.SeverityCritical)
		f.Message = "found key " + canary
		f.LineHash = canary
		f.BlockHash = canary
		f.Fingerprints = map[string]string{"gitleaks/v1": canary}
		f.SecondaryLocations = []model.SecondaryLocation{{Message: canary}}
		gs := GroupFindings([]model.Finding{f, f}, by, nil)
		if len(gs) == 0 {
			t.Fatal("no groups")
		}
		j, err := json.Marshal(gs)
		if err != nil {
			t.Fatal(err)
		}
		if s := fmt.Sprintf("%+v", gs); strings.Contains(s, canary) || strings.Contains(string(j), canary) {
			t.Fatalf("%s: canary leaked: %s", by, s)
		}
	}
}

func TestGroupFindingModeKeepsSecretRules(t *testing.T) {
	f := model.Finding{
		EngineID:     "gitleaks",
		EngineRuleID: "aws-key",
		Location:     model.Location{Path: "a/b.env", StartLine: 7},
		Fingerprints: map[string]string{"x": "fp"},
		LineHash:     "lh",
	}
	gs := GroupFindings([]model.Finding{f}, config.GroupFinding, nil)
	if len(gs) != 1 {
		t.Fatalf("got %d groups", len(gs))
	}
	g := gs[0]
	if g.Kind != KindSecret || len(g.Locations) != 0 || g.Key == Key(f) || strings.Contains(g.Title, "7") {
		t.Fatalf("secret leaked into finding-mode group: %+v", g)
	}
}

func TestGroupCVELogicalLocation(t *testing.T) {
	mk := func(logical string) model.Finding {
		return model.Finding{EngineID: "trivy", EngineRuleID: "CVE-2024-0001", Severity: model.SeverityMajor,
			Location: model.Location{Logical: logical}}
	}
	gs := GroupFindings([]model.Finding{mk("lodash@4.17.20"), mk("express@4.17.1"), mk("lodash@4.17.20")}, config.GroupRootCause, nil)
	cves := byKind(gs, KindCVE)
	if len(cves) != 2 {
		t.Fatalf("cve groups = %+v", cves)
	}
	titles := map[string]int{}
	for _, g := range cves {
		titles[g.Title] = g.Count
	}
	if titles["CVE-2024-0001 in lodash@4.17.20"] != 2 || titles["CVE-2024-0001 in express@4.17.1"] != 1 {
		t.Fatalf("titles = %v", titles)
	}
}
