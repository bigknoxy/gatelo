package tracking

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// analyse is a tiny deterministic analyser: BUG( -> test:bug, TODO -> test:todo.
func analyse(files map[string]string) []Finding {
	var out []Finding
	for path, content := range files {
		lines := strings.Split(content, "\n")
		for i, l := range lines {
			for _, r := range []struct{ tok, rule string }{{"BUG(", "test:bug"}, {"TODO", "test:todo"}} {
				if strings.Contains(l, r.tok) {
					out = append(out, Finding{
						Rule: r.rule, Engine: "test", Path: path, Line: i + 1,
						Message: "found " + r.tok, LineHash: LineHash(l), BlockHash: BlockHash(lines, i),
					})
				}
			}
		}
	}
	return out
}

type history struct {
	t      *testing.T
	state  []Issue
	files  map[string]string
	n      int
	engVer string
}

func newHistory(t *testing.T) *history { return &history{t: t, files: map[string]string{}} }

// step applies a snapshot (with optional renames old->new) and returns results.
func (h *history) step(files map[string]string, renames map[string]string) []Result {
	h.t.Helper()
	findings := analyse(files)
	deleted := map[string]bool{}
	for p := range h.files {
		if _, ok := files[p]; ok {
			continue
		}
		if _, ok := renames[p]; !ok {
			deleted[p] = true
		}
	}
	analysed := map[string]bool{}
	for p := range files {
		analysed[p] = true
	}
	in := Input{
		Previous: h.state, Findings: findings,
		Engines:     map[string]EngineRun{"test": {OK: true, Files: analysed, Deleted: deleted}},
		ActiveRules: map[string]bool{"test:bug": true, "test:todo": true},
		Renames:     renames,
		NewKey:      func() string { h.n++; return fmt.Sprintf("K%d", h.n) },
	}
	rs := Match(in)
	checkInvariants(h.t, in, rs)
	h.state = nil
	for _, r := range rs {
		h.state = append(h.state, r.Issue)
	}
	h.files = files
	return rs
}

// checkInvariants asserts properties that must hold for every Match call.
func checkInvariants(t *testing.T, in Input, rs []Result) {
	t.Helper()
	seen := map[string]bool{}
	var matched, unmatchedPrev, nonFixed int
	for _, r := range rs {
		if seen[r.Issue.Key] {
			t.Fatalf("duplicate key %s", r.Issue.Key)
		}
		seen[r.Issue.Key] = true
		switch r.Outcome {
		case OutcomeMatched, OutcomeNew, OutcomeReopened:
			matched++
		default:
			unmatchedPrev++
		}
		if r.Issue.Status != "fixed" {
			nonFixed++
		}
	}
	if matched != len(in.Findings) {
		t.Fatalf("every finding must map to exactly one result: %d results for %d findings", matched, len(in.Findings))
	}
	prevKeys := map[string]Issue{}
	for _, p := range in.Previous {
		prevKeys[p.Key] = p
		if !seen[p.Key] {
			t.Fatalf("previous issue %s lost", p.Key)
		}
	}
	for _, r := range rs {
		if p, ok := prevKeys[r.Issue.Key]; ok && (p.Rule != r.Issue.Rule || p.Engine != r.Issue.Engine) {
			t.Fatalf("key %s changed rule/engine", p.Key)
		}
	}
	if len(rs) != len(in.Findings)+len(in.Previous)-(matched-countNew(rs)) {
		t.Fatalf("result count inconsistent")
	}
}

func countNew(rs []Result) int {
	n := 0
	for _, r := range rs {
		if r.Outcome == OutcomeNew {
			n++
		}
	}
	return n
}

func outcomes(rs []Result) map[Outcome]int {
	m := map[Outcome]int{}
	for _, r := range rs {
		m[r.Outcome]++
	}
	return m
}

func open(h *history) []Issue {
	var o []Issue
	for _, i := range h.state {
		if i.Status != "fixed" {
			o = append(o, i)
		}
	}
	return o
}

func only(t *testing.T, h *history) Issue {
	t.Helper()
	o := open(h)
	if len(o) != 1 {
		t.Fatalf("want 1 open issue, got %+v", o)
	}
	return o[0]
}

func fn(body string) string {
	return "func f() {\n\ta := 1\n" + body + "\n\tb := 2\n}"
}

func TestHistory(t *testing.T) {
	t.Run("insert lines above", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "x\nBUG(1)\ny"}, nil)
		k := only(t, h).Key
		rs := h.step(map[string]string{"a.go": "n1\nn2\nn3\nx\nBUG(1)\ny"}, nil)
		if i := only(t, h); i.Key != k || i.Line != 5 || outcomes(rs)[OutcomeMatched] != 1 {
			t.Fatalf("%+v %v", i, rs)
		}
	})
	t.Run("whitespace-only edit", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "x\n  BUG(1)\ny"}, nil)
		k := only(t, h).Key
		rs := h.step(map[string]string{"a.go": "x\n\t\tBUG( 1 )  \ny"}, nil)
		if only(t, h).Key != k || rs[0].Pass != PassExact {
			t.Fatalf("%+v", rs)
		}
	})
	t.Run("edit unrelated line in block", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "a\nb\nBUG(1)\nc\nd"}, nil)
		k := only(t, h).Key
		rs := h.step(map[string]string{"a.go": "a\nCHANGED\nBUG(1)\nc\nd"}, nil)
		if only(t, h).Key != k || rs[0].Outcome != OutcomeMatched {
			t.Fatalf("%+v", rs)
		}
	})
	t.Run("move function within file", func(t *testing.T) {
		h := newHistory(t)
		other := "func g() {\n\tx()\n}"
		h.step(map[string]string{"a.go": fn("\tBUG(1)") + "\n" + other}, nil)
		k := only(t, h).Key
		h.step(map[string]string{"a.go": other + "\n" + fn("\tBUG(1)")}, nil)
		if i := only(t, h); i.Key != k || i.Line != 6 {
			t.Fatalf("%+v", i)
		}
	})
	t.Run("move function to another file", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "pre\n" + fn("\tBUG(1)"), "b.go": "keep"}, nil)
		k := only(t, h).Key
		rs := h.step(map[string]string{"a.go": "pre", "b.go": "keep\nmore\n" + fn("\tBUG(1)")}, nil)
		i := only(t, h)
		if i.Key != k || i.Path != "b.go" || rs[0].Pass != PassBlock {
			t.Fatalf("%+v %+v", i, rs)
		}
	})
	t.Run("rename file", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "x\nBUG(1)\ny"}, nil)
		k := only(t, h).Key
		h.step(map[string]string{"b.go": "x\nBUG(1)\ny"}, map[string]string{"a.go": "b.go"})
		if i := only(t, h); i.Key != k || i.Path != "b.go" {
			t.Fatalf("%+v", i)
		}
	})
	t.Run("rename and edit", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "1\n2\n3\n4\nBUG(1)\n5"}, nil)
		k := only(t, h).Key
		rs := h.step(map[string]string{"b.go": "head\n1\n2\n3\n4\n  BUG(1)\nfive"}, map[string]string{"a.go": "b.go"})
		if i := only(t, h); i.Key != k || i.Path != "b.go" || rs[0].Outcome != OutcomeMatched {
			t.Fatalf("%+v", i)
		}
	})
	t.Run("revert a fix reopens same key", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "x\nBUG(1)\ny"}, nil)
		k := only(t, h).Key
		rs := h.step(map[string]string{"a.go": "x\ny"}, nil)
		if rs[0].Outcome != OutcomeClosed || rs[0].Reason != "fixed" || len(open(h)) != 0 {
			t.Fatalf("%+v", rs)
		}
		h.step(map[string]string{"a.go": "x\ny"}, nil) // stays fixed, kept
		rs = h.step(map[string]string{"a.go": "x\nBUG(1)\ny"}, nil)
		if rs[0].Outcome != OutcomeReopened || rs[0].Issue.Key != k || h.n != 1 {
			t.Fatalf("%+v", rs)
		}
	})
	t.Run("delete the line", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "x\nBUG(1)\ny"}, nil)
		rs := h.step(map[string]string{"a.go": "x\ny"}, nil)
		if rs[0].Outcome != OutcomeClosed || rs[0].Reason != "fixed" || rs[0].Issue.Status != "fixed" {
			t.Fatalf("%+v", rs)
		}
	})
	t.Run("delete the file", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "x\nBUG(1)\ny", "b.go": "z"}, nil)
		rs := h.step(map[string]string{"b.go": "z"}, nil)
		if rs[0].Outcome != OutcomeClosed || rs[0].Reason != "file_deleted" {
			t.Fatalf("%+v", rs)
		}
	})
	t.Run("duplicate the buggy line", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "x\nBUG(1)\ny"}, nil)
		k := only(t, h).Key
		rs := h.step(map[string]string{"a.go": "x\nBUG(1)\nBUG(1)\ny"}, nil)
		o := outcomes(rs)
		if o[OutcomeMatched] != 1 || o[OutcomeNew] != 1 || len(open(h)) != 2 {
			t.Fatalf("%+v", rs)
		}
		if rs[0].Issue.Key != k || rs[0].Issue.Line != 2 {
			t.Fatalf("old key should stay on the nearest line: %+v", rs[0])
		}
	})
	t.Run("force-push replay is idempotent", func(t *testing.T) {
		h := newHistory(t)
		snap := map[string]string{"a.go": "x\nBUG(1)\nTODO a\ny", "b.go": "BUG(2)"}
		h.step(snap, nil)
		before := len(h.state)
		rs := h.step(snap, nil)
		o := outcomes(rs)
		if o[OutcomeMatched] != before || len(rs) != before || h.n != before {
			t.Fatalf("not idempotent: %v", o)
		}
		rs = h.step(snap, nil)
		if outcomes(rs)[OutcomeMatched] != before {
			t.Fatal("third run differs")
		}
	})
	t.Run("two rules on one line stay distinct", func(t *testing.T) {
		h := newHistory(t)
		h.step(map[string]string{"a.go": "BUG( TODO"}, nil)
		h.step(map[string]string{"a.go": "pad\nBUG( TODO"}, nil)
		if len(open(h)) != 2 || h.n != 2 {
			t.Fatalf("%+v", h.state)
		}
	})
}

func TestHistoryRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(20260101))
	h := newHistory(t)
	files := map[string][]string{"f0.go": {"a", "BUG(0)", "b"}, "f1.go": {"TODO x", "c"}}
	nextFile := 2
	vocab := []string{"BUG(1)", "BUG(2)", "TODO later", "plain", "other", "  BUG(1)  ", "x := 1", ""}
	keyRule := map[string]string{}

	snapshot := func() map[string]string {
		m := map[string]string{}
		for p, ls := range files {
			m[p] = strings.Join(ls, "\n")
		}
		return m
	}
	paths := func() []string {
		var ps []string
		for p := range files {
			ps = append(ps, p)
		}
		sort.Strings(ps)
		return ps
	}
	h.step(snapshot(), nil)
	for step := 1; step <= 20; step++ {
		renames := map[string]string{}
		for n := 1 + rng.Intn(3); n > 0; n-- {
			ps := paths()
			p := ps[rng.Intn(len(ps))]
			ls := files[p]
			switch op := rng.Intn(7); {
			case op == 0 || len(ls) == 0:
				at := rng.Intn(len(ls) + 1)
				ls = append(ls[:at:at], append([]string{vocab[rng.Intn(len(vocab))]}, ls[at:]...)...)
			case op == 1:
				at := rng.Intn(len(ls))
				ls = append(ls[:at:at], ls[at+1:]...)
			case op == 2:
				ls = append([]string(nil), ls...)
				ls[rng.Intn(len(ls))] = vocab[rng.Intn(len(vocab))]
			case op == 3 && len(ps) > 1 && len(renames) == 0:
				np := fmt.Sprintf("f%d.go", nextFile)
				nextFile++
				files[np] = ls
				delete(files, p)
				renames[p] = np
				continue
			case op == 4 && len(ps) > 1 && len(renames) == 0:
				delete(files, p)
				continue
			case op == 5:
				np := fmt.Sprintf("f%d.go", nextFile)
				nextFile++
				files[np] = []string{vocab[rng.Intn(len(vocab))], "BUG(9)"}
				continue
			}
			files[p] = ls
		}
		// h.files must reflect pre-step state; renamed sources may have been edited
		// before renaming in the same step, which is fine (rename + edit).
		h.step(snapshot(), renames)
		for _, i := range h.state {
			if r, ok := keyRule[i.Key]; ok && r != i.Rule {
				t.Fatalf("step %d: key %s reused for rule %s (was %s)", step, i.Key, i.Rule, r)
			}
			keyRule[i.Key] = i.Rule
		}
		if got, want := len(open(h)), len(analyse(snapshot())); got != want {
			t.Fatalf("step %d: %d non-fixed issues, %d findings", step, got, want)
		}
	}
}
