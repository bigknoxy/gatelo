package tracking

import (
	"cmp"
	"slices"
	"strings"
)

// Finding is one raw finding from the new analysis.
type Finding struct {
	Rule, Engine, Path string
	Line               int // 1-based
	Message            string
	LineHash           string
	BlockHash          string
	// Fingerprints are engine-supplied (SARIF partialFingerprints).
	Fingerprints map[string]string
}

// Issue is a tracked issue from the previous state of the branch.
type Issue struct {
	// Key is the stable key; it never changes once assigned.
	Key                string
	Rule, Engine, Path string
	Line               int
	Message            string
	LineHash           string
	BlockHash          string
	Fingerprints       map[string]string
	// Status is one of "open", "confirmed", "accepted", "false_positive", "fixed".
	Status string
	// ClosedFrom is the status the issue had when the matcher closed it ("" for
	// an issue that is not fixed). When the issue matches a finding again it
	// gets that status back, so a "false_positive" or "accepted" decision
	// survives a close and reopen. The caller must persist it with the issue.
	ClosedFrom string
}

// EngineRun describes how one engine fared in the new analysis.
type EngineRun struct {
	// OK reports that the engine ran to completion.
	OK bool
	// Files is the set of files (new paths) the engine analysed.
	Files map[string]bool
	// Deleted is the set of paths known to be deleted in this analysis. An
	// unmatched issue whose effective path is in Deleted closes with reason
	// "file_deleted".
	Deleted map[string]bool
}

// Input is everything Match needs.
type Input struct {
	// Previous holds all issues of the branch, including fixed ones.
	Previous []Issue
	// Findings are the raw findings of the new analysis.
	Findings []Finding
	// Engines is keyed by engine id; an engine absent from the map did not run.
	Engines map[string]EngineRun
	// ActiveRules is the set of rule ids active in the profile for this analysis.
	ActiveRules map[string]bool
	// Renames maps old path to new path, as git reports.
	Renames map[string]string
	// PrevEngineVersions and EngineVersions map engine id to version (may be nil).
	PrevEngineVersions, EngineVersions map[string]string
	// NewKey generates a key for a new issue.
	NewKey func() string
}

// Outcome is what happened to an issue in this analysis.
type Outcome string

// Outcomes.
const (
	OutcomeMatched  Outcome = "matched"  // previous issue matched a finding
	OutcomeNew      Outcome = "new"      // finding with no previous issue
	OutcomeClosed   Outcome = "closed"   // previous issue became fixed
	OutcomeReopened Outcome = "reopened" // fixed issue matched a finding again
	OutcomeKept     Outcome = "kept"     // previous issue carried over unchanged
)

// Passes, in the order they run.
const (
	PassFingerprint = "fingerprint"
	PassExact       = "exact"
	PassLineHash    = "linehash"
	PassBlock       = "block"
)

// Reasons for closed and kept outcomes.
const (
	ReasonFixed           = "fixed"
	ReasonRuleRemoved     = "rule_removed"
	ReasonFileDeleted     = "file_deleted"
	ReasonEngineChanged   = "engine_changed"
	ReasonEngineMissing   = "engine_missing"
	ReasonEngineFailed    = "engine_failed"
	ReasonFileNotAnalysed = "file_not_analysed"
)

// StatusOpen and StatusFixed are the statuses the matcher itself assigns.
const (
	StatusOpen  = "open"
	StatusFixed = "fixed"
)

// Result is the outcome for one issue.
type Result struct {
	// Issue is the resulting issue state (location, message and hashes are
	// updated from the finding when matched).
	Issue Issue
	// Outcome says what happened.
	Outcome Outcome
	// Pass is the pass that matched ("fingerprint", "exact", "linehash",
	// "block"), or "" when nothing matched.
	Pass string
	// Reason is set for closed ("fixed", "rule_removed", "file_deleted",
	// "engine_changed") and kept ("engine_missing", "engine_failed",
	// "file_not_analysed") outcomes.
	Reason string
}

type scopeKey [3]string // rule, engine, path-or-blockhash

type groupKey [5]string // rule, engine, path, line hash, message-or-""

// alignLimit caps the size of the alignment table (cells) for one group of
// identical lines; larger groups are paired in line order without optimising.
var alignLimit = 1 << 20

// Match matches new findings against previous issues.
//
// Result order is deterministic and independent of input order: first one
// result per finding (matched, reopened or new) in the order path, line, rule,
// engine, message, hashes, fingerprints; then one result per unmatched
// previous issue (closed or kept) ordered by Key, then path, then line.
// Previous issues must have unique keys.
//
// Every pass prefers a previous issue that is not fixed over a fixed one, so
// a stale fixed issue never takes a finding from a live issue.
//
// The exact and linehash passes pair identical lines of one file in line
// order with the smallest total line distance (an order-preserving
// alignment), so a block of duplicate lines that shifts keeps each issue on
// its own line. The fingerprint and block passes are greedy per finding
// (nearest line; the block pass prefers the same file), not a global optimum.
//
// Renames apply to every previous issue at the old path, also when a new file
// now exists at that path. An issue renamed to a path that no engine analyses
// is kept ("file_not_analysed") until that path is analysed or deleted. The
// block pass has no path restriction: code copied to another file can take
// the key of an issue whose own line no longer matches anything.
func Match(in Input) []Result {
	order := make([]int, len(in.Findings))
	fps := make([]string, len(in.Findings))
	for i := range order {
		order[i] = i
		fps[i] = canonFingerprints(in.Findings[i].Fingerprints)
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := in.Findings[a], in.Findings[b]
		return cmp.Or(
			cmp.Compare(x.Path, y.Path), cmp.Compare(x.Line, y.Line),
			cmp.Compare(x.Rule, y.Rule), cmp.Compare(x.Engine, y.Engine),
			cmp.Compare(x.Message, y.Message), cmp.Compare(x.LineHash, y.LineHash),
			cmp.Compare(x.BlockHash, y.BlockHash), cmp.Compare(fps[a], fps[b]),
		)
	})

	effPath := func(p Issue) string {
		if np, ok := in.Renames[p.Path]; ok {
			return np
		}
		return p.Path
	}
	byPath := map[scopeKey][]int{}
	byBlock := map[scopeKey][]int{}
	for i, p := range in.Previous {
		k := scopeKey{p.Rule, p.Engine, effPath(p)}
		byPath[k] = append(byPath[k], i)
		if p.BlockHash != "" {
			bk := scopeKey{p.Rule, p.Engine, p.BlockHash}
			byBlock[bk] = append(byBlock[bk], i)
		}
	}

	used := make([]bool, len(in.Previous))
	matchOf := make([]int, len(in.Findings)) // previous index or -1
	passOf := make([]string, len(in.Findings))
	for i := range matchOf {
		matchOf[i] = -1
	}

	assign := func(fi, pi int, pass string) {
		used[pi], matchOf[fi], passOf[fi] = true, pi, pass
	}

	// better reports whether candidate c beats candidate b for finding f: not
	// fixed, then same file, then nearest line, lower line, lower Key.
	better := func(f Finding, c, b int) bool {
		p, q := in.Previous[c], in.Previous[b]
		return cmp.Or(
			cmpBool(p.Status == StatusFixed, q.Status == StatusFixed),
			cmpBool(effPath(p) != f.Path, effPath(q) != f.Path),
			cmp.Compare(absInt(p.Line-f.Line), absInt(q.Line-f.Line)),
			cmp.Compare(p.Line, q.Line), cmp.Compare(p.Key, q.Key)) < 0
	}
	greedy := func(pass string, cands func(Finding) []int, ok func(Finding, Issue) bool) {
		for _, fi := range order {
			if matchOf[fi] >= 0 {
				continue
			}
			f := in.Findings[fi]
			b := -1
			for _, c := range cands(f) {
				if !used[c] && ok(f, in.Previous[c]) && (b < 0 || better(f, c, b)) {
					b = c
				}
			}
			if b >= 0 {
				assign(fi, b, pass)
			}
		}
	}

	// aligned matches findings and previous issues that share rule, engine,
	// file and line hash (and message when withMessage), group by group.
	aligned := func(pass string, withMessage bool) {
		key := func(rule, engine, path, lh, msg string) groupKey {
			if !withMessage {
				msg = ""
			}
			return groupKey{rule, engine, path, lh, msg}
		}
		prevBy := map[groupKey][]int{}
		for i, p := range in.Previous {
			if !used[i] { // an empty line hash is never looked up: see below
				k := key(p.Rule, p.Engine, effPath(p), p.LineHash, p.Message)
				prevBy[k] = append(prevBy[k], i)
			}
		}
		findBy := map[groupKey][]int{}
		var keys []groupKey
		for _, fi := range order {
			f := in.Findings[fi]
			if matchOf[fi] >= 0 || f.LineHash == "" { // blank lines never match by hash
				continue
			}
			k := key(f.Rule, f.Engine, f.Path, f.LineHash, f.Message)
			if len(prevBy[k]) == 0 {
				continue
			}
			if len(findBy[k]) == 0 {
				keys = append(keys, k)
			}
			findBy[k] = append(findBy[k], fi)
		}
		for _, k := range keys {
			for _, fixed := range []bool{false, true} {
				var ps, fs, pl, fl []int
				for _, pi := range prevBy[k] {
					if (in.Previous[pi].Status == StatusFixed) == fixed {
						ps = append(ps, pi)
					}
				}
				slices.SortFunc(ps, func(a, b int) int {
					x, y := in.Previous[a], in.Previous[b]
					return cmp.Or(cmp.Compare(x.Line, y.Line), cmp.Compare(x.Key, y.Key))
				})
				for _, pi := range ps {
					pl = append(pl, in.Previous[pi].Line)
				}
				for _, fi := range findBy[k] { // already in line order
					if matchOf[fi] < 0 {
						fs = append(fs, fi)
						fl = append(fl, in.Findings[fi].Line)
					}
				}
				for i, j := range align(fl, pl) {
					if j >= 0 {
						assign(fs[i], ps[j], pass)
					}
				}
			}
		}
	}

	greedy(PassFingerprint,
		func(f Finding) []int { return byPath[scopeKey{f.Rule, f.Engine, f.Path}] },
		func(f Finding, p Issue) bool {
			for k, v := range f.Fingerprints {
				if v != "" && p.Fingerprints[k] == v {
					return true
				}
			}
			return false
		})
	aligned(PassExact, true)
	aligned(PassLineHash, false)
	// byBlock holds no empty hash, so a finding without one finds nothing.
	greedy(PassBlock,
		func(f Finding) []int { return byBlock[scopeKey{f.Rule, f.Engine, f.BlockHash}] },
		func(Finding, Issue) bool { return true })

	results := make([]Result, 0, len(in.Findings)+len(in.Previous))
	for _, fi := range order {
		f := in.Findings[fi]
		if pi := matchOf[fi]; pi >= 0 {
			iss := in.Previous[pi]
			iss.Path, iss.Line, iss.Message = f.Path, f.Line, f.Message
			iss.LineHash, iss.BlockHash = f.LineHash, f.BlockHash
			if len(f.Fingerprints) > 0 { // keep stored ones when the engine sends none
				iss.Fingerprints = f.Fingerprints
			}
			out := OutcomeMatched
			if iss.Status == StatusFixed {
				iss.Status, out = StatusOpen, OutcomeReopened
				if iss.ClosedFrom != "" {
					iss.Status = iss.ClosedFrom
				}
				iss.ClosedFrom = ""
			}
			results = append(results, Result{Issue: iss, Outcome: out, Pass: passOf[fi]})
			continue
		}
		results = append(results, Result{Outcome: OutcomeNew, Issue: Issue{
			Key: in.NewKey(), Rule: f.Rule, Engine: f.Engine, Path: f.Path, Line: f.Line,
			Message: f.Message, LineHash: f.LineHash, BlockHash: f.BlockHash,
			Fingerprints: f.Fingerprints, Status: StatusOpen,
		}})
	}

	var rest []int
	for i := range in.Previous {
		if !used[i] {
			rest = append(rest, i)
		}
	}
	slices.SortStableFunc(rest, func(a, b int) int {
		x, y := in.Previous[a], in.Previous[b]
		return cmp.Or(cmp.Compare(x.Key, y.Key), cmp.Compare(x.Path, y.Path), cmp.Compare(x.Line, y.Line))
	})
	for _, i := range rest {
		results = append(results, closeOrKeep(in, in.Previous[i], effPath(in.Previous[i])))
	}
	return results
}

// closeOrKeep applies the scoped closing rules to an unmatched previous issue.
func closeOrKeep(in Input, p Issue, eff string) Result {
	kept := func(reason string) Result { return Result{Issue: p, Outcome: OutcomeKept, Reason: reason} }
	closed := func(reason string) Result {
		p.ClosedFrom, p.Status = p.Status, StatusFixed
		return Result{Issue: p, Outcome: OutcomeClosed, Reason: reason}
	}
	if p.Status == StatusFixed {
		return kept("")
	}
	run, ran := in.Engines[p.Engine]
	switch {
	case !ran:
		return kept(ReasonEngineMissing)
	case !run.OK:
		return kept(ReasonEngineFailed)
	case !in.ActiveRules[p.Rule]:
		return closed(ReasonRuleRemoved)
	case run.Deleted[eff]:
		return closed(ReasonFileDeleted)
	case !run.Files[eff]:
		return kept(ReasonFileNotAnalysed)
	}
	pv, ok1 := in.PrevEngineVersions[p.Engine]
	nv, ok2 := in.EngineVersions[p.Engine]
	if ok1 && ok2 && pv != nv {
		return closed(ReasonEngineChanged)
	}
	return closed(ReasonFixed)
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// canonFingerprints returns a canonical string for a fingerprint map.
func canonFingerprints(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "\x00" + m[k] + "\x00")
	}
	return b.String()
}

// align pairs two ascending line lists one-to-one and in order, matching
// every element of the shorter list, with the smallest total line distance.
// It returns, for each element of a, the index of its partner in b or -1.
// On equal cost the lower-line elements of the longer list are used.
func align(a, b []int) []int {
	res := make([]int, len(a))
	for i := range res {
		res[i] = -1
	}
	if len(a) == 0 || len(b) == 0 {
		return res
	}
	if len(a) > len(b) {
		for j, i := range align(b, a) {
			res[i] = j
		}
		return res
	}
	n, m := len(a), len(b)
	if (n+1)*(m+1) > alignLimit {
		for i := range a {
			res[i] = i
		}
		return res
	}
	// c[i][j]: least cost of matching a[:i] into b[:j].
	w := m + 1
	c := make([]int, (n+1)*w)
	for i := 1; i <= n; i++ {
		for j := i; j <= m; j++ {
			v := c[(i-1)*w+j-1] + absInt(a[i-1]-b[j-1])
			if j > i && c[i*w+j-1] <= v {
				v = c[i*w+j-1]
			}
			c[i*w+j] = v
		}
	}
	for i, j := n, m; i > 0; j-- {
		if j > i && c[i*w+j-1] == c[i*w+j] {
			continue
		}
		res[i-1] = j - 1
		i--
	}
	return res
}
