package dedup

import (
	"math/rand"
	"reflect"
	"testing"

	"gatelo/internal/scanner/model"
)

func finding(engine, rule, canonical, path string, line int, severity model.Severity, suppressed bool, message string) model.Finding {
	f := model.Finding{EngineID: engine, EngineRuleID: rule, CanonicalRuleID: canonical, Location: model.Location{Path: path, StartLine: line}, Severity: severity, Message: message}
	if suppressed {
		f.Suppressed = &model.Suppression{Kind: "inline"}
	}
	return f
}

func TestKey(t *testing.T) {
	if got := Key("gosec", "G401"); got != "gosec/G401" {
		t.Fatalf("got %q", got)
	}
}

func TestCanonicalize(t *testing.T) {
	input := []model.Finding{finding("a", "r", "", "x", 1, model.SeverityMinor, false, ""), finding("b", "r", "preset", "x", 2, model.SeverityMajor, false, "")}
	before := append([]model.Finding(nil), input...)
	got := Canonicalize(input, Map{"a/r": "mapped", "b/r": "overwritten"})
	if got[0].CanonicalRuleID != "mapped" || got[1].CanonicalRuleID != "preset" {
		t.Fatalf("unexpected IDs: %+v", got)
	}
	if !reflect.DeepEqual(input, before) {
		t.Fatal("Canonicalize modified input")
	}
	got[0].EngineID = "changed"
	if input[0].EngineID == "changed" {
		t.Fatal("result aliases input elements")
	}
	if got := Canonicalize([]model.Finding{finding("e", "r", "", "", 0, "", false, "")}, Map{}); got[0].CanonicalRuleID != "e:r" {
		t.Fatalf("fallback: %+v", got)
	}
	if got := Canonicalize(nil, nil); got != nil {
		t.Fatalf("nil input: %#v", got)
	}
	if got := Canonicalize([]model.Finding{}, nil); len(got) != 0 {
		t.Fatalf("empty input: %#v", got)
	}
}

func TestDedupRules(t *testing.T) {
	cases := []struct {
		name                  string
		input                 []model.Finding
		precedence            []string
		wantKept, wantDropped []model.Finding
	}{
		{name: "cross engine winner, first winner gets aggregate, others retain attributes", input: []model.Finding{
			finding("z", "z1", "c", "a", 1, model.SeverityInfo, true, "z"),
			finding("a", "a1", "c", "a", 1, model.SeverityMajor, false, "a1"),
			finding("a", "a2", "c", "a", 1, model.SeverityMinor, false, "a2"),
		}, precedence: []string{"a"}, wantKept: []model.Finding{
			finding("a", "a1", "c", "a", 1, model.SeverityMajor, false, "a1"),
			finding("a", "a2", "c", "a", 1, model.SeverityMinor, false, "a2"),
		}, wantDropped: []model.Finding{finding("z", "z1", "c", "a", 1, model.SeverityInfo, true, "z")}},
		{name: "listed precedence then unlisted then engine lexical tie", input: []model.Finding{
			finding("z", "r", "c", "p", 1, model.SeverityMinor, false, "z"), finding("b", "r", "c", "p", 1, model.SeverityMinor, false, "b"), finding("a", "r", "c", "p", 1, model.SeverityMinor, false, "a"),
		}, wantKept: []model.Finding{finding("a", "r", "c", "p", 1, model.SeverityMinor, false, "a")}, wantDropped: []model.Finding{finding("b", "r", "c", "p", 1, model.SeverityMinor, false, "b"), finding("z", "r", "c", "p", 1, model.SeverityMinor, false, "z")}},
		{name: "single engine group untouched", input: []model.Finding{finding("a", "r1", "c", "p", 1, model.SeverityMinor, false, "1"), finding("a", "r2", "c", "p", 1, model.SeverityMajor, true, "2")}, wantKept: []model.Finding{finding("a", "r1", "c", "p", 1, model.SeverityMinor, false, "1"), finding("a", "r2", "c", "p", 1, model.SeverityMajor, true, "2")}},
		{name: "empty canonical, path and line isolate groups", input: []model.Finding{
			finding("a", "r", "", "p", 1, model.SeverityMinor, false, "empty"), finding("b", "r", "", "p", 1, model.SeverityMajor, false, "empty2"),
			finding("a", "r", "c", "p", 1, model.SeverityMinor, false, "one"), finding("b", "r", "c", "q", 1, model.SeverityMajor, false, "path"), finding("b", "r", "c", "p", 2, model.SeverityMajor, false, "line"),
		}, wantKept: []model.Finding{
			finding("a", "r", "", "p", 1, model.SeverityMinor, false, "empty"), finding("b", "r", "", "p", 1, model.SeverityMajor, false, "empty2"), finding("a", "r", "c", "p", 1, model.SeverityMinor, false, "one"), finding("b", "r", "c", "q", 1, model.SeverityMajor, false, "path"), finding("b", "r", "c", "p", 2, model.SeverityMajor, false, "line"),
		}},
		{name: "all suppressed stays suppressed", input: []model.Finding{finding("a", "r", "c", "p", 1, model.SeverityMinor, true, "a"), finding("b", "r", "c", "p", 1, model.SeverityMajor, true, "b")}, precedence: []string{"a"}, wantKept: []model.Finding{finding("a", "r", "c", "p", 1, model.SeverityMajor, true, "a")}, wantDropped: []model.Finding{finding("b", "r", "c", "p", 1, model.SeverityMajor, true, "b")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := append([]model.Finding(nil), tc.input...)
			before := append([]model.Finding(nil), input...)
			kept, dropped := Dedup(input, tc.precedence)
			model.SortFindings(tc.wantKept)
			model.SortFindings(tc.wantDropped)
			if !reflect.DeepEqual(kept, tc.wantKept) || !reflect.DeepEqual(dropped, tc.wantDropped) {
				t.Fatalf("kept=%+v dropped=%+v; want %+v and %+v", kept, dropped, tc.wantKept, tc.wantDropped)
			}
			if len(kept)+len(dropped) != len(input) {
				t.Fatal("output cardinality mismatch")
			}
			if !reflect.DeepEqual(input, before) {
				t.Fatal("Dedup modified input")
			}
		})
	}
}

func TestDedupDeterminismNilAndEmpty(t *testing.T) {
	if k, d := Dedup(nil, nil); k != nil || d != nil {
		t.Fatalf("nil input gave %#v %#v", k, d)
	}
	if k, d := Dedup([]model.Finding{}, nil); len(k) != 0 || len(d) != 0 {
		t.Fatalf("empty input gave %#v %#v", k, d)
	}
	fs := []model.Finding{finding("a", "1", "c", "p", 1, model.SeverityMinor, false, "a1"), finding("a", "2", "c", "p", 1, model.SeverityMajor, false, "a2"), finding("b", "1", "c", "p", 1, model.SeverityBlocker, true, "b"), finding("x", "r", "", "q", 2, model.SeverityInfo, false, "x")}
	wantK, wantD := Dedup(fs, nil)
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 100; i++ {
		shuffled := append([]model.Finding(nil), fs...)
		r.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		k, d := Dedup(shuffled, nil)
		if !reflect.DeepEqual(k, wantK) || !reflect.DeepEqual(d, wantD) {
			t.Fatalf("permutation %d differs", i)
		}
	}
}

func TestDedupTotalOrderForSortTies(t *testing.T) {
	fs := []model.Finding{finding("a", "r", "c", "p", 1, model.SeverityMinor, true, "same"), finding("a", "r", "c", "p", 1, model.SeverityMajor, false, "same"), finding("b", "r", "c", "p", 1, model.SeverityInfo, false, "same")}
	wantK, wantD := Dedup(fs, []string{"a", "b"})
	for i := range fs {
		for j := range fs {
			shuffled := append([]model.Finding(nil), fs...)
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
			k, d := Dedup(shuffled, []string{"a", "b"})
			if !reflect.DeepEqual(k, wantK) || !reflect.DeepEqual(d, wantD) {
				t.Fatalf("permutation %d,%d differs: %#v %#v", i, j, k, d)
			}
		}
	}
}

func TestDedupPrecedenceAndAggregation(t *testing.T) {
	fs := []model.Finding{finding("z", "r", "c", "p", 1, model.SeverityMinor, true, "z"), finding("a", "r", "c", "p", 1, model.SeverityBlocker, false, "a")}
	k, _ := Dedup(fs, []string{"z", "a"})
	if len(k) != 1 || k[0].EngineID != "z" || k[0].Suppressed != nil || k[0].Severity != model.SeverityBlocker {
		t.Fatalf("kept = %#v", k)
	}
}

// Findings without a line share a group per path. When any engine's copy is
// new code, the finding that is kept is new code.
func TestDedupKeepsNewCodeForPathOnlyFindings(t *testing.T) {
	winner := finding("a", "pkcs12", "c", "p.pfx", 0, model.SeverityMajor, false, "a")
	loser := finding("b", "pkcs12-file", "c", "p.pfx", 0, model.SeverityMajor, false, "b")
	loser.IsNewCode = true
	for _, fs := range [][]model.Finding{{winner, loser}, {loser, winner}} {
		k, d := Dedup(fs, []string{"a", "b"})
		if len(k) != 1 || k[0].EngineID != "a" || !k[0].IsNewCode || len(d) != 1 {
			t.Fatalf("kept %#v dropped %#v", k, d)
		}
	}
}
