package tracking

import (
	"reflect"
	"testing"
)

// These tests pin defects found in review of the first matcher prototype.

func withStatus(i Issue, s string) Issue { i.Status = s; return i }

func TestTriageSurvivesCloseAndReopen(t *testing.T) {
	for _, st := range []string{"false_positive", "accepted", "confirmed", "open"} {
		p := withStatus(iss("K", "r1", "a.go", 1, "h"), st)
		closed := Match(baseInput([]Issue{p}, nil, "a.go"))[0]
		if closed.Outcome != OutcomeClosed || closed.Issue.Status != StatusFixed || closed.Issue.ClosedFrom != st {
			t.Fatalf("%s: close = %+v", st, closed)
		}
		// Stays closed, and keeps ClosedFrom, while nothing matches.
		still := Match(baseInput([]Issue{closed.Issue}, nil, "a.go"))[0]
		if still.Outcome != OutcomeKept || still.Issue.ClosedFrom != st {
			t.Fatalf("%s: still = %+v", st, still)
		}
		re := Match(baseInput([]Issue{still.Issue}, []Finding{fnd("r1", "a.go", 1, "h")}, "a.go"))[0]
		if re.Outcome != OutcomeReopened || re.Issue.Key != "K" || re.Issue.Status != st || re.Issue.ClosedFrom != "" {
			t.Fatalf("%s: reopen = %+v", st, re)
		}
	}
	// A fixed issue from before ClosedFrom existed reopens as open.
	old := withStatus(iss("K", "r1", "a.go", 1, "h"), StatusFixed)
	re := Match(baseInput([]Issue{old}, []Finding{fnd("r1", "a.go", 1, "h")}, "a.go"))[0]
	if re.Outcome != OutcomeReopened || re.Issue.Status != StatusOpen {
		t.Fatalf("legacy reopen = %+v", re)
	}
}

func TestFixedIssueNeverStealsMatch(t *testing.T) {
	a := withStatus(iss("A", "r1", "a.go", 10, "h"), "false_positive")
	b := withStatus(iss("B", "r1", "a.go", 12, "h"), StatusFixed)
	// The finding sits exactly on the fixed issue's old line.
	rs := Match(baseInput([]Issue{b, a}, []Finding{fnd("r1", "a.go", 12, "h")}, "a.go"))
	if r := byKey(t, rs, "A"); r.Outcome != OutcomeMatched || r.Issue.Status != "false_positive" || r.Issue.Line != 12 {
		t.Fatalf("A = %+v", r)
	}
	if r := byKey(t, rs, "B"); r.Outcome != OutcomeKept || r.Issue.Status != StatusFixed {
		t.Fatalf("B = %+v", r)
	}

	// Same preference in the greedy passes (fingerprint, block).
	fa, fb := a, b
	fa.Fingerprints, fb.Fingerprints = map[string]string{"k": "v"}, map[string]string{"k": "v"}
	f := fnd("r1", "a.go", 12, "other")
	f.Fingerprints = map[string]string{"k": "v"}
	rs = Match(baseInput([]Issue{fb, fa}, []Finding{f}, "a.go"))
	if r := byKey(t, rs, "A"); r.Outcome != OutcomeMatched || r.Pass != PassFingerprint {
		t.Fatalf("fingerprint A = %+v", r)
	}
	ba, bb := a, b
	ba.BlockHash, bb.BlockHash = "B", "B"
	f = fnd("r1", "z.go", 12, "other")
	f.BlockHash = "B"
	rs = Match(baseInput([]Issue{bb, ba}, []Finding{f}, "a.go", "z.go"))
	if r := byKey(t, rs, "A"); r.Outcome != OutcomeMatched || r.Pass != PassBlock {
		t.Fatalf("block A = %+v", r)
	}

	// With two findings the fixed issue is used for the second one.
	rs = Match(baseInput([]Issue{b, a}, []Finding{fnd("r1", "a.go", 12, "h"), fnd("r1", "a.go", 30, "h")}, "a.go"))
	if r := byKey(t, rs, "A"); r.Issue.Line != 12 || r.Outcome != OutcomeMatched {
		t.Fatalf("A = %+v", r)
	}
	if r := byKey(t, rs, "B"); r.Issue.Line != 30 || r.Outcome != OutcomeReopened {
		t.Fatalf("B = %+v", r)
	}
}

func TestDuplicateLinesKeepOrderUnderShift(t *testing.T) {
	a := withStatus(iss("A", "r1", "a.go", 10, "h"), "false_positive")
	b := iss("B", "r1", "a.go", 11, "h")
	// Both identical lines move down by one.
	rs := Match(baseInput([]Issue{a, b}, []Finding{fnd("r1", "a.go", 12, "h"), fnd("r1", "a.go", 11, "h")}, "a.go"))
	if r := byKey(t, rs, "A"); r.Issue.Line != 11 || r.Issue.Status != "false_positive" {
		t.Fatalf("A = %+v", r)
	}
	if r := byKey(t, rs, "B"); r.Issue.Line != 12 || r.Issue.Status != StatusOpen {
		t.Fatalf("B = %+v", r)
	}
	// Same in the linehash pass (message changed).
	f1, f2 := fnd("r1", "a.go", 11, "h"), fnd("r1", "a.go", 12, "h")
	f1.Message, f2.Message = "m2", "m2"
	rs = Match(baseInput([]Issue{a, b}, []Finding{f1, f2}, "a.go"))
	if ra, rb := byKey(t, rs, "A"), byKey(t, rs, "B"); ra.Issue.Line != 11 || rb.Issue.Line != 12 || ra.Pass != PassLineHash {
		t.Fatalf("linehash A = %+v B = %+v", ra, rb)
	}
}

func TestAlign(t *testing.T) {
	cases := []struct {
		a, b, want []int
	}{
		{nil, []int{1}, []int{}},
		{[]int{1}, nil, []int{-1}},
		{[]int{11, 12}, []int{10, 11}, []int{0, 1}},         // equal counts: in order
		{[]int{11}, []int{10, 11}, []int{1}},                // nearest
		{[]int{11}, []int{10, 12}, []int{0}},                // tie: lower line
		{[]int{15, 35}, []int{10, 20, 30}, []int{0, 2}},     // shift with a deletion
		{[]int{10, 20, 30}, []int{15, 35}, []int{0, -1, 1}}, // more findings than issues
		{[]int{10, 12}, []int{11}, []int{0, -1}},            // tie: lower-line finding
		{[]int{5, 6, 7}, []int{1, 5, 6, 7, 50}, []int{1, 2, 3}},
	}
	for _, c := range cases {
		if got := align(c.a, c.b); !reflect.DeepEqual(got, c.want) {
			t.Errorf("align(%v, %v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
	// Over the table limit: paired in order without optimising.
	old := alignLimit
	alignLimit = 3
	defer func() { alignLimit = old }()
	if got := align([]int{11}, []int{10, 11}); !reflect.DeepEqual(got, []int{0}) {
		t.Errorf("over limit: %v", got)
	}
}

// align must never cost more than brute force over all order-preserving pairings.
func TestAlignOptimal(t *testing.T) {
	var brute func(a, b []int) int
	brute = func(a, b []int) int {
		if len(a) == 0 {
			return 0
		}
		best := -1
		for j := 0; j+len(a) <= len(b); j++ {
			if c := absInt(a[0]-b[j]) + brute(a[1:], b[j+1:]); best < 0 || c < best {
				best = c
			}
		}
		return best
	}
	seed := uint32(7)
	next := func(n int) int { seed = seed*1664525 + 1013904223; return int(seed>>16) % n }
	for range 2000 {
		a, b := make([]int, 1+next(4)), make([]int, 0)
		for range len(a) + next(4) {
			b = append(b, 0)
		}
		for _, s := range [][]int{a, b} {
			l := 0
			for i := range s {
				l += 1 + next(6)
				s[i] = l
			}
		}
		got, cost, last := align(a, b), 0, -1
		for i, j := range got {
			if j <= last {
				t.Fatalf("align(%v, %v) = %v: not in order or unmatched", a, b, got)
			}
			last = j
			cost += absInt(a[i] - b[j])
		}
		if want := brute(a, b); cost != want {
			t.Fatalf("align(%v, %v) = %v cost %d, want %d", a, b, got, cost, want)
		}
	}
}

func TestFingerprintOnlyDifferenceIsOrderIndependent(t *testing.T) {
	f1, f2 := fnd("r1", "a.go", 1, "h"), fnd("r1", "a.go", 1, "h")
	f1.Fingerprints = map[string]string{"k": "1", "j": "x"}
	f2.Fingerprints = map[string]string{"k": "2", "j": "x"}
	x := Match(baseInput(nil, []Finding{f1, f2}, "a.go"))
	y := Match(baseInput(nil, []Finding{f2, f1}, "a.go"))
	if !reflect.DeepEqual(x, y) {
		t.Fatalf("order dependent:\n%+v\n%+v", x, y)
	}
	if x[0].Issue.Fingerprints["k"] != "1" || x[0].Issue.Key == x[1].Issue.Key {
		t.Fatalf("unexpected order: %+v", x)
	}
}

func TestSortTieBreaksAreOrderIndependent(t *testing.T) {
	// Findings that differ only in message, line hash or block hash.
	mk := func(msg, lh, bh string) Finding {
		f := fnd("r1", "a.go", 1, lh)
		f.Message, f.BlockHash = msg, bh
		return f
	}
	for _, pair := range [][2]Finding{
		{mk("a", "h", "b"), mk("b", "h", "b")},
		{mk("a", "h1", "b"), mk("a", "h2", "b")},
		{mk("a", "h", "b1"), mk("a", "h", "b2")},
	} {
		x := Match(baseInput(nil, []Finding{pair[0], pair[1]}, "a.go"))
		y := Match(baseInput(nil, []Finding{pair[1], pair[0]}, "a.go"))
		if !reflect.DeepEqual(x, y) {
			t.Fatalf("order dependent:\n%+v\n%+v", x, y)
		}
	}
	// Unmatched previous issues come out by Key whatever the input order.
	p1, p2 := iss("A", "r1", "a.go", 9, "h1"), iss("B", "r1", "a.go", 1, "h2")
	for _, prev := range [][]Issue{{p1, p2}, {p2, p1}} {
		rs := Match(baseInput(prev, nil, "a.go"))
		if rs[0].Issue.Key != "A" || rs[1].Issue.Key != "B" {
			t.Fatalf("order = %s, %s", rs[0].Issue.Key, rs[1].Issue.Key)
		}
	}
}

func TestStoredFingerprintsKeptWhenFindingHasNone(t *testing.T) {
	p := iss("K", "r1", "a.go", 1, "h")
	p.Fingerprints = map[string]string{"k": "v"}
	r := Match(baseInput([]Issue{p}, []Finding{fnd("r1", "a.go", 1, "h")}, "a.go"))[0]
	if r.Issue.Fingerprints["k"] != "v" {
		t.Fatalf("fingerprints lost: %+v", r.Issue)
	}
	f := fnd("r1", "a.go", 1, "h")
	f.Fingerprints = map[string]string{"k": "new"}
	r = Match(baseInput([]Issue{p}, []Finding{f}, "a.go"))[0]
	if r.Issue.Fingerprints["k"] != "new" {
		t.Fatalf("fingerprints not updated: %+v", r.Issue)
	}
}

func TestDeletedUsesRenamedPath(t *testing.T) {
	p := iss("K", "r1", "old.go", 1, "h")
	in := baseInput([]Issue{p}, nil, "old.go")
	in.Renames = map[string]string{"old.go": "new.go"}
	in.Engines = map[string]EngineRun{"e1": {OK: true, Files: map[string]bool{"old.go": true}, Deleted: map[string]bool{"new.go": true}}}
	if r := Match(in)[0]; r.Outcome != OutcomeClosed || r.Reason != ReasonFileDeleted {
		t.Fatalf("got %+v", r)
	}
	// The old path being deleted says nothing about the renamed file.
	in.Engines = map[string]EngineRun{"e1": {OK: true, Files: map[string]bool{}, Deleted: map[string]bool{"old.go": true}}}
	if r := Match(in)[0]; r.Outcome != OutcomeKept || r.Reason != ReasonFileNotAnalysed {
		t.Fatalf("got %+v", r)
	}
}

func TestEngineChangeDoesNotCloseUnanalysedFile(t *testing.T) {
	p := withStatus(iss("K", "r1", "a.go", 1, "h"), "accepted")
	in := baseInput([]Issue{p}, nil, "b.go")
	in.PrevEngineVersions, in.EngineVersions = map[string]string{"e1": "1"}, map[string]string{"e1": "2"}
	if r := Match(in)[0]; r.Outcome != OutcomeKept || r.Reason != ReasonFileNotAnalysed || r.Issue.Status != "accepted" {
		t.Fatalf("got %+v", r)
	}
}

func TestBlockPassPrefersSameFile(t *testing.T) {
	// A is on the finding's line number but in another file.
	a, b := iss("A", "r1", "a.go", 90, "h1"), iss("B", "r1", "b.go", 5, "h2")
	a.BlockHash, b.BlockHash = "B", "B"
	f := fnd("r1", "b.go", 90, "h3")
	f.BlockHash = "B"
	rs := Match(baseInput([]Issue{a, b}, []Finding{f}, "b.go"))
	if r := byKey(t, rs, "B"); r.Outcome != OutcomeMatched || r.Pass != PassBlock {
		t.Fatalf("B = %+v", r)
	}
}

func TestCandidateOrderDoesNotChangeChoice(t *testing.T) {
	if cmpBool(false, false) != 0 || cmpBool(true, true) != 0 || cmpBool(false, true) != -1 || cmpBool(true, false) != 1 {
		t.Fatal("cmpBool: false must sort before true")
	}
	// Greedy passes: the live, same-file issue wins whichever comes first.
	live, fixed := iss("A", "r1", "a.go", 1, "h1"), withStatus(iss("B", "r1", "a.go", 1, "h2"), StatusFixed)
	other := iss("0", "r1", "c.go", 50, "h3") // nearest line and lowest key, but another file
	live.BlockHash, fixed.BlockHash, other.BlockHash = "B", "B", "B"
	f := fnd("r1", "a.go", 50, "h9")
	f.BlockHash = "B"
	for _, prev := range [][]Issue{{live, fixed, other}, {other, fixed, live}, {fixed, other, live}} {
		rs := Match(baseInput(prev, []Finding{f}, "a.go"))
		if r := byKey(t, rs, "A"); r.Outcome != OutcomeMatched || r.Pass != PassBlock {
			t.Fatalf("A = %+v", r)
		}
		if r := byKey(t, rs, "B"); r.Outcome != OutcomeKept || r.Issue.Status != StatusFixed {
			t.Fatalf("B = %+v", r)
		}
	}
}

func TestGreedyTieBreaks(t *testing.T) {
	fp := map[string]string{"k": "v"}
	mk := func(key string, line int) Issue {
		p := iss(key, "r1", "a.go", line, "h"+key)
		p.Fingerprints = fp
		return p
	}
	f := fnd("r1", "a.go", 20, "new")
	f.Fingerprints = fp
	// Nearest line wins over lower line and lower key.
	rs := Match(baseInput([]Issue{mk("A", 1), mk("B", 18)}, []Finding{f}, "a.go"))
	if r := byKey(t, rs, "B"); r.Outcome != OutcomeMatched || r.Pass != PassFingerprint {
		t.Fatalf("nearest: B = %+v", r)
	}
	// Same distance: the lower line wins over the lower key.
	rs = Match(baseInput([]Issue{mk("A", 22), mk("B", 18)}, []Finding{f}, "a.go"))
	if r := byKey(t, rs, "B"); r.Outcome != OutcomeMatched {
		t.Fatalf("lower line: B = %+v", r)
	}
	// Same line: the lower key wins.
	rs = Match(baseInput([]Issue{mk("B", 18), mk("A", 18)}, []Finding{f}, "a.go"))
	if r := byKey(t, rs, "A"); r.Outcome != OutcomeMatched {
		t.Fatalf("lower key: A = %+v", r)
	}
}

func TestOneIssueIsNeverMatchedTwice(t *testing.T) {
	fp := map[string]string{"k": "v"}
	p := iss("K", "r1", "a.go", 5, "h")
	p.Fingerprints, p.BlockHash = fp, "B"
	f1, f2 := fnd("r1", "a.go", 5, "x"), fnd("r1", "a.go", 6, "y")
	f1.Fingerprints, f2.Fingerprints = fp, fp
	f1.BlockHash, f2.BlockHash = "B", "B"
	rs := Match(baseInput([]Issue{p}, []Finding{f1, f2}, "a.go"))
	if len(rs) != 2 || rs[0].Issue.Key != "K" || rs[0].Outcome != OutcomeMatched ||
		rs[1].Outcome != OutcomeNew || rs[1].Issue.Key == "K" {
		t.Fatalf("got %+v", rs)
	}
}

func TestEmptyLineHashNeverMatchesByHash(t *testing.T) {
	p := iss("K", "r1", "a.go", 5, "")
	rs := Match(baseInput([]Issue{p}, []Finding{fnd("r1", "a.go", 5, "")}, "a.go"))
	if len(rs) != 2 || rs[0].Outcome != OutcomeNew || rs[1].Outcome != OutcomeClosed || rs[1].Issue.Key != "K" {
		t.Fatalf("got %+v", rs)
	}
}

func TestEngineChangedNeedsBothVersions(t *testing.T) {
	for _, vs := range [][2]map[string]string{
		{{"e1": "1"}, nil}, {nil, {"e1": "2"}},
	} {
		in := baseInput([]Issue{iss("K", "r1", "a.go", 1, "h")}, nil, "a.go")
		in.PrevEngineVersions, in.EngineVersions = vs[0], vs[1]
		if r := Match(in)[0]; r.Outcome != OutcomeClosed || r.Reason != ReasonFixed {
			t.Fatalf("got %+v", r)
		}
	}
}
