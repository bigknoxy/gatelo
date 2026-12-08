package tracking

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

func counter() func() string {
	n := 0
	return func() string { n++; return fmt.Sprintf("N%d", n) }
}

func iss(key, rule, path string, line int, lh string) Issue {
	return Issue{Key: key, Rule: rule, Engine: "e1", Path: path, Line: line, Message: "m", LineHash: lh, Status: "open"}
}

func fnd(rule, path string, line int, lh string) Finding {
	return Finding{Rule: rule, Engine: "e1", Path: path, Line: line, Message: "m", LineHash: lh}
}

func okEngine(files ...string) map[string]EngineRun {
	fs := map[string]bool{}
	for _, f := range files {
		fs[f] = true
	}
	return map[string]EngineRun{"e1": {OK: true, Files: fs}}
}

func baseInput(prev []Issue, fs []Finding, files ...string) Input {
	return Input{
		Previous: prev, Findings: fs, Engines: okEngine(files...),
		ActiveRules: map[string]bool{"r1": true, "r2": true}, NewKey: counter(),
	}
}

// byKey returns the result carrying key k.
func byKey(t *testing.T, rs []Result, k string) Result {
	t.Helper()
	for _, r := range rs {
		if r.Issue.Key == k {
			return r
		}
	}
	t.Fatalf("key %s not in results %+v", k, rs)
	return Result{}
}

func TestPasses(t *testing.T) {
	fpIssue := iss("K1", "r1", "a.go", 10, "old")
	fpIssue.Fingerprints = map[string]string{"fp/v1": "abc"}
	fpFind := fnd("r1", "a.go", 50, "different")
	fpFind.Message = "other"
	fpFind.Fingerprints = map[string]string{"fp/v1": "abc", "x": "1"}

	blkIssue := iss("K1", "r1", "a.go", 10, "old")
	blkIssue.BlockHash = "B"
	blkFind := fnd("r1", "b.go", 3, "different")
	blkFind.BlockHash = "B"

	emptyFP := iss("K1", "r1", "a.go", 10, "")
	emptyFP.Fingerprints = map[string]string{"fp": ""}
	emptyFPFind := fnd("r1", "a.go", 10, "")
	emptyFPFind.Fingerprints = map[string]string{"fp": ""}

	diffMsg := fnd("r1", "a.go", 11, "h")
	diffMsg.Message = "changed"

	tests := []struct {
		name     string
		prev     Issue
		find     Finding
		wantPass string // "" means no match
	}{
		{"fingerprint ignores hashes and message", fpIssue, fpFind, PassFingerprint},
		{"fingerprint needs same path", fpIssue, func() Finding { f := fpFind; f.Path = "z.go"; return f }(), ""},
		{"empty fingerprints never match", emptyFP, emptyFPFind, ""},
		{"exact", iss("K1", "r1", "a.go", 10, "h"), fnd("r1", "a.go", 12, "h"), PassExact},
		{"linehash when message differs", iss("K1", "r1", "a.go", 10, "h"), diffMsg, PassLineHash},
		{"linehash needs same path", iss("K1", "r1", "a.go", 10, "h"), fnd("r1", "b.go", 10, "h"), ""},
		{"empty linehash never matches", iss("K1", "r1", "a.go", 10, ""), fnd("r1", "a.go", 10, ""), ""},
		{"block moves across files", blkIssue, blkFind, PassBlock},
		{"empty block never matches", iss("K1", "r1", "a.go", 1, "x"), fnd("r1", "b.go", 1, "y"), ""},
		{"different rule", iss("K1", "r1", "a.go", 10, "h"), fnd("r2", "a.go", 10, "h"), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput([]Issue{tc.prev}, []Finding{tc.find}, "a.go", "b.go", "z.go")
			rs := Match(in)
			if tc.wantPass == "" {
				if rs[0].Outcome != OutcomeNew {
					t.Fatalf("want new, got %+v", rs[0])
				}
				return
			}
			r := rs[0]
			if r.Outcome != OutcomeMatched || r.Pass != tc.wantPass || r.Issue.Key != "K1" || len(rs) != 1 {
				t.Fatalf("got %+v", rs)
			}
			if r.Issue.Path != tc.find.Path || r.Issue.Line != tc.find.Line || r.Issue.Message != tc.find.Message ||
				r.Issue.LineHash != tc.find.LineHash || r.Issue.BlockHash != tc.find.BlockHash ||
				!reflect.DeepEqual(r.Issue.Fingerprints, tc.find.Fingerprints) {
				t.Errorf("issue not refreshed from finding: %+v", r.Issue)
			}
		})
	}
}

func TestPassPrecedence(t *testing.T) {
	t.Run("exact beats nearer linehash-only", func(t *testing.T) {
		near := iss("NEAR", "r1", "a.go", 10, "h")
		near.Message = "other"
		far := iss("FAR", "r1", "a.go", 90, "h") // exact message match
		rs := Match(baseInput([]Issue{near, far}, []Finding{fnd("r1", "a.go", 10, "h")}, "a.go"))
		if r := byKey(t, rs, "FAR"); r.Outcome != OutcomeMatched || r.Pass != PassExact {
			t.Fatalf("FAR: %+v", r)
		}
		if r := byKey(t, rs, "NEAR"); r.Outcome != OutcomeClosed {
			t.Fatalf("NEAR: %+v", r)
		}
	})
	t.Run("fingerprint beats exact", func(t *testing.T) {
		fp := iss("FP", "r1", "a.go", 50, "zzz")
		fp.Fingerprints = map[string]string{"k": "v"}
		ex := iss("EX", "r1", "a.go", 10, "h")
		f := fnd("r1", "a.go", 10, "h")
		f.Fingerprints = map[string]string{"k": "v"}
		rs := Match(baseInput([]Issue{ex, fp}, []Finding{f}, "a.go"))
		if r := byKey(t, rs, "FP"); r.Pass != PassFingerprint {
			t.Fatalf("FP: %+v", r)
		}
		if r := byKey(t, rs, "EX"); r.Outcome != OutcomeClosed {
			t.Fatalf("EX: %+v", r)
		}
	})
	t.Run("later pass never steals from earlier pass", func(t *testing.T) {
		// Findings F1 (line 1) and F2 (line 2). F1 only linehash-matches K1;
		// F2 exact-matches K1. Exact runs first, so F2 gets K1 and F1 is new,
		// even though F1 sorts first.
		k1 := iss("K1", "r1", "a.go", 1, "h")
		f1 := fnd("r1", "a.go", 1, "h")
		f1.Message = "different"
		f2 := fnd("r1", "a.go", 2, "h")
		rs := Match(baseInput([]Issue{k1}, []Finding{f1, f2}, "a.go"))
		if rs[0].Outcome != OutcomeNew || rs[1].Issue.Key != "K1" || rs[1].Pass != PassExact {
			t.Fatalf("%+v", rs)
		}
	})
	t.Run("block pass only for leftovers", func(t *testing.T) {
		a := iss("A", "r1", "a.go", 5, "h")
		a.BlockHash = "B"
		f := fnd("r1", "a.go", 5, "h")
		f.BlockHash = "B"
		if r := Match(baseInput([]Issue{a}, []Finding{f}, "a.go"))[0]; r.Pass != PassExact {
			t.Fatalf("%+v", r)
		}
	})
}

func TestTieBreaks(t *testing.T) {
	tests := []struct {
		name    string
		prev    []Issue
		find    Finding
		wantKey string
	}{
		{"nearest line wins", []Issue{iss("A", "r1", "a.go", 5, "h"), iss("B", "r1", "a.go", 21, "h")}, fnd("r1", "a.go", 20, "h"), "B"},
		{"equal distance: lower prev line", []Issue{iss("A", "r1", "a.go", 22, "h"), iss("B", "r1", "a.go", 18, "h")}, fnd("r1", "a.go", 20, "h"), "B"},
		{"same line: lower key", []Issue{iss("Z", "r1", "a.go", 20, "h"), iss("A", "r1", "a.go", 20, "h")}, fnd("r1", "a.go", 20, "h"), "A"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rs := Match(baseInput(tc.prev, []Finding{tc.find}, "a.go"))
			if rs[0].Outcome != OutcomeMatched || rs[0].Issue.Key != tc.wantKey {
				t.Fatalf("want %s got %+v", tc.wantKey, rs[0])
			}
		})
	}
}

func TestDuplicateLinesOneToOne(t *testing.T) {
	prev := []Issue{iss("A", "r1", "a.go", 3, "h"), iss("B", "r1", "a.go", 4, "h")}
	fs := []Finding{fnd("r1", "a.go", 3, "h"), fnd("r1", "a.go", 4, "h"), fnd("r1", "a.go", 5, "h")}
	rs := Match(baseInput(prev, fs, "a.go"))
	if len(rs) != 3 {
		t.Fatalf("len %d", len(rs))
	}
	if a, b := byKey(t, rs, "A"), byKey(t, rs, "B"); a.Issue.Line != 3 || b.Issue.Line != 4 {
		t.Errorf("A=%d B=%d", a.Issue.Line, b.Issue.Line)
	}
	if rs[2].Outcome != OutcomeNew || rs[2].Issue.Line != 5 {
		t.Errorf("third: %+v", rs[2])
	}
	// Reverse: fewer findings than issues, one issue closes.
	rs = Match(baseInput(prev, fs[:1], "a.go"))
	if byKey(t, rs, "A").Outcome != OutcomeMatched || byKey(t, rs, "B").Outcome != OutcomeClosed {
		t.Errorf("%+v", rs)
	}
}

func TestStatusHandling(t *testing.T) {
	for _, st := range []string{"open", "confirmed", "accepted", "false_positive"} {
		t.Run("preserve "+st, func(t *testing.T) {
			p := iss("K", "r1", "a.go", 1, "h")
			p.Status = st
			r := Match(baseInput([]Issue{p}, []Finding{fnd("r1", "a.go", 9, "h")}, "a.go"))[0]
			if r.Outcome != OutcomeMatched || r.Issue.Status != st || r.Issue.Key != "K" {
				t.Fatalf("%+v", r)
			}
		})
	}
	t.Run("fixed reopens as open with same key", func(t *testing.T) {
		p := iss("K", "r1", "a.go", 1, "h")
		p.Status = "fixed"
		r := Match(baseInput([]Issue{p}, []Finding{fnd("r1", "a.go", 9, "h")}, "a.go"))[0]
		if r.Outcome != OutcomeReopened || r.Issue.Status != "open" || r.Issue.Key != "K" || r.Pass != PassExact {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("unmatched fixed is kept untouched", func(t *testing.T) {
		p := iss("K", "r1", "a.go", 1, "h")
		p.Status = "fixed"
		in := baseInput([]Issue{p}, nil, "a.go")
		in.Engines = nil // even with the engine absent, no reason is attached
		r := Match(in)[0]
		if r.Outcome != OutcomeKept || r.Reason != "" || !reflect.DeepEqual(r.Issue, p) {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("new finding", func(t *testing.T) {
		f := fnd("r1", "a.go", 1, "h")
		f.BlockHash = "B"
		r := Match(baseInput(nil, []Finding{f}, "a.go"))[0]
		if r.Outcome != OutcomeNew || r.Issue.Status != "open" || r.Issue.Key != "N1" || r.Issue.BlockHash != "B" {
			t.Fatalf("%+v", r)
		}
	})
}

func TestClosingRules(t *testing.T) {
	prev := func(status string) Issue { p := iss("K", "r1", "a.go", 1, "h"); p.Status = status; return p }
	tests := []struct {
		name       string
		mod        func(*Input)
		status     string
		wantOut    Outcome
		wantReason string
		wantStatus string
	}{
		{"fixed", func(*Input) {}, "open", OutcomeClosed, "fixed", "fixed"},
		{"triage closes too: false_positive", func(*Input) {}, "false_positive", OutcomeClosed, "fixed", "fixed"},
		{"triage closes too: accepted", func(*Input) {}, "accepted", OutcomeClosed, "fixed", "fixed"},
		{"engine missing", func(in *Input) { in.Engines = map[string]EngineRun{} }, "open", OutcomeKept, "engine_missing", "open"},
		{"other engine only", func(in *Input) {
			in.Engines = map[string]EngineRun{"e2": {OK: true, Files: map[string]bool{"a.go": true}}}
		}, "open", OutcomeKept, "engine_missing", "open"},
		{"engine failed", func(in *Input) { in.Engines["e1"] = EngineRun{OK: false, Files: map[string]bool{"a.go": true}} }, "open", OutcomeKept, "engine_failed", "open"},
		{"rule removed", func(in *Input) { in.ActiveRules = map[string]bool{"r2": true} }, "open", OutcomeClosed, "rule_removed", "fixed"},
		{"rule removed beats engine change", func(in *Input) {
			in.ActiveRules = nil
			in.PrevEngineVersions, in.EngineVersions = map[string]string{"e1": "1"}, map[string]string{"e1": "2"}
		}, "open", OutcomeClosed, "rule_removed", "fixed"},
		{"file not analysed", func(in *Input) { in.Engines["e1"] = EngineRun{OK: true, Files: map[string]bool{"b.go": true}} }, "open", OutcomeKept, "file_not_analysed", "open"},
		{"file deleted", func(in *Input) {
			in.Engines["e1"] = EngineRun{OK: true, Files: map[string]bool{}, Deleted: map[string]bool{"a.go": true}}
		}, "open", OutcomeClosed, "file_deleted", "fixed"},
		{"deleted via rename target", func(in *Input) {
			in.Renames = map[string]string{"a.go": "n.go"}
			in.Engines["e1"] = EngineRun{OK: true, Files: map[string]bool{"n.go": true}}
		}, "open", OutcomeClosed, "fixed", "fixed"},
		{"renamed file not analysed", func(in *Input) {
			in.Renames = map[string]string{"a.go": "n.go"}
			in.Engines["e1"] = EngineRun{OK: true, Files: map[string]bool{"a.go": true}}
		}, "open", OutcomeKept, "file_not_analysed", "open"},
		{"engine upgraded", func(in *Input) {
			in.PrevEngineVersions, in.EngineVersions = map[string]string{"e1": "1"}, map[string]string{"e1": "2"}
		}, "open", OutcomeClosed, "engine_changed", "fixed"},
		{"same version", func(in *Input) {
			in.PrevEngineVersions, in.EngineVersions = map[string]string{"e1": "1"}, map[string]string{"e1": "1"}
		}, "open", OutcomeClosed, "fixed", "fixed"},
		{"version unknown on one side", func(in *Input) { in.EngineVersions = map[string]string{"e1": "2"} }, "open", OutcomeClosed, "fixed", "fixed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput([]Issue{prev(tc.status)}, nil, "a.go")
			tc.mod(&in)
			rs := Match(in)
			r := rs[0]
			if len(rs) != 1 || r.Outcome != tc.wantOut || r.Reason != tc.wantReason || r.Issue.Status != tc.wantStatus || r.Issue.Key != "K" {
				t.Fatalf("got %+v", rs)
			}
		})
	}
}

func TestEngineCrashClosesNothing(t *testing.T) {
	var prev []Issue
	for i := 0; i < 10; i++ {
		prev = append(prev, iss(fmt.Sprintf("K%02d", i), "r1", "a.go", i+1, fmt.Sprintf("h%d", i)))
	}
	for name, engines := range map[string]map[string]EngineRun{
		"crashed": {"e1": {OK: false}}, "absent": nil,
	} {
		in := baseInput(prev, nil, "a.go")
		in.Engines = engines
		for _, r := range Match(in) {
			if r.Outcome != OutcomeKept || r.Issue.Status != "open" {
				t.Errorf("%s: %+v", name, r)
			}
		}
	}
}

func TestPartialScanClosesOnlyAnalysed(t *testing.T) {
	prev := []Issue{iss("A", "r1", "a.go", 1, "ha"), iss("B", "r1", "b.go", 1, "hb"), iss("C", "r1", "c.go", 1, "hc")}
	rs := Match(baseInput(prev, nil, "a.go", "b.go"))
	if byKey(t, rs, "A").Outcome != OutcomeClosed || byKey(t, rs, "B").Outcome != OutcomeClosed {
		t.Error("analysed files must close")
	}
	if r := byKey(t, rs, "C"); r.Outcome != OutcomeKept || r.Reason != "file_not_analysed" {
		t.Errorf("C: %+v", r)
	}
}

func TestRenamePass(t *testing.T) {
	tests := []struct {
		name     string
		prev     Issue
		find     Finding
		wantPass string
	}{
		{"exact after rename", iss("K", "r1", "old.go", 4, "h"), fnd("r1", "new.go", 4, "h"), PassExact},
		{"linehash after rename", iss("K", "r1", "old.go", 4, "h"), func() Finding { f := fnd("r1", "new.go", 4, "h"); f.Message = "x"; return f }(), PassLineHash},
		{"fingerprint after rename", func() Issue {
			p := iss("K", "r1", "old.go", 4, "q")
			p.Fingerprints = map[string]string{"a": "1"}
			return p
		}(),
			func() Finding {
				f := fnd("r1", "new.go", 9, "z")
				f.Fingerprints = map[string]string{"a": "1"}
				return f
			}(), PassFingerprint},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput([]Issue{tc.prev}, []Finding{tc.find}, "new.go")
			in.Renames = map[string]string{"old.go": "new.go"}
			r := Match(in)[0]
			if r.Outcome != OutcomeMatched || r.Pass != tc.wantPass || r.Issue.Path != "new.go" {
				t.Fatalf("%+v", r)
			}
		})
	}
	t.Run("without rename info same-path passes miss", func(t *testing.T) {
		in := baseInput([]Issue{iss("K", "r1", "old.go", 4, "h")}, []Finding{fnd("r1", "new.go", 4, "h")}, "new.go")
		if Match(in)[0].Outcome != OutcomeNew {
			t.Fatal("expected new")
		}
	})
}

func TestBlockMoveAcrossFiles(t *testing.T) {
	p := iss("K", "r1", "a.go", 10, "old")
	p.BlockHash = "B"
	f := fnd("r1", "b.go", 77, "new")
	f.BlockHash = "B"
	rs := Match(baseInput([]Issue{p}, []Finding{f}, "a.go", "b.go"))
	if len(rs) != 1 || rs[0].Pass != PassBlock || rs[0].Issue.Path != "b.go" || rs[0].Issue.Key != "K" {
		t.Fatalf("%+v", rs)
	}
}

func TestEngineIsolation(t *testing.T) {
	p := iss("K", "r1", "a.go", 1, "h")
	p.Engine = "e2"
	p.BlockHash = "B"
	f := fnd("r1", "a.go", 1, "h")
	f.BlockHash = "B"
	in := baseInput([]Issue{p}, []Finding{f}, "a.go")
	in.Engines["e2"] = EngineRun{OK: true, Files: map[string]bool{"a.go": true}}
	rs := Match(in)
	if rs[0].Outcome != OutcomeNew || rs[0].Issue.Engine != "e1" {
		t.Errorf("finding must be new: %+v", rs[0])
	}
	if rs[1].Outcome != OutcomeClosed || rs[1].Issue.Key != "K" {
		t.Errorf("e2 issue must close independently: %+v", rs[1])
	}
}

func TestDeterminism(t *testing.T) {
	var prev []Issue
	var fs []Finding
	for i := 0; i < 12; i++ {
		lh := fmt.Sprintf("h%d", i%4) // many duplicates to stress tie-breaks
		path := fmt.Sprintf("f%d.go", i%3)
		p := iss(fmt.Sprintf("K%02d", i), "r1", path, i*3+1, lh)
		p.BlockHash = fmt.Sprintf("B%d", i%5)
		prev = append(prev, p)
		f := fnd("r1", path, i*3+2+(i%2), lh)
		f.BlockHash = fmt.Sprintf("B%d", (i+1)%5)
		fs = append(fs, f)
	}
	mk := func(p []Issue, f []Finding) Input {
		in := baseInput(p, f, "f0.go", "f1.go", "f2.go")
		in.Renames = map[string]string{"f2.go": "f2.go"}
		return in
	}
	want := Match(mk(prev, fs))
	for seed := int64(1); seed <= 50; seed++ {
		rng := rand.New(rand.NewSource(seed))
		p := append([]Issue(nil), prev...)
		f := append([]Finding(nil), fs...)
		rng.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] })
		rng.Shuffle(len(f), func(i, j int) { f[i], f[j] = f[j], f[i] })
		if got := Match(mk(p, f)); !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d: results differ\n got %+v\nwant %+v", seed, got, want)
		}
	}
}
