// Package dedup canonicalizes rules and merges cross-engine duplicate findings.
package dedup

import (
	"encoding/json"
	"sort"

	"gatelo/internal/scanner/model"
)

// Map maps "engineID/engineRuleID" keys to canonical rule IDs.
type Map map[string]string

// Key returns the map key for an engine rule.
func Key(engineID, engineRuleID string) string { return engineID + "/" + engineRuleID }

// Canonicalize returns a copy of fs with missing canonical IDs filled in.
func Canonicalize(fs []model.Finding, m Map) []model.Finding {
	out := append([]model.Finding(nil), fs...)
	for i := range out {
		if out[i].CanonicalRuleID != "" {
			continue
		}
		if id, ok := m[Key(out[i].EngineID, out[i].EngineRuleID)]; ok {
			out[i].CanonicalRuleID = id
		} else {
			out[i].CanonicalRuleID = out[i].EngineID + ":" + out[i].EngineRuleID
		}
	}
	return out
}

type groupKey struct {
	canonical, path string
	line            int
}

// Dedup returns kept and dropped findings in SortFindings order.
func Dedup(fs []model.Finding, precedence []string) (kept, dropped []model.Finding) {
	rank := make(map[string]int, len(precedence))
	for i, engine := range precedence {
		if _, exists := rank[engine]; !exists {
			rank[engine] = i
		}
	}
	rankOf := func(engine string) int {
		if r, ok := rank[engine]; ok {
			return r
		}
		return len(precedence)
	}

	groups := make(map[groupKey][]model.Finding)
	for _, f := range fs {
		if f.CanonicalRuleID == "" {
			kept = append(kept, f)
			continue
		}
		k := groupKey{f.CanonicalRuleID, f.Location.Path, f.Location.StartLine}
		groups[k] = append(groups[k], f)
	}
	for _, members := range groups {
		engines := make(map[string]struct{})
		for _, f := range members {
			engines[f.EngineID] = struct{}{}
		}
		if len(engines) < 2 {
			kept = append(kept, members...)
			continue
		}
		winner := ""
		for engine := range engines {
			if winner == "" || rankOf(engine) < rankOf(winner) || (rankOf(engine) == rankOf(winner) && engine < winner) {
				winner = engine
			}
		}
		totalSort(members)
		best, bestRank := model.Severity(""), -1
		allSuppressed := true
		anyNew, anySecurity, anySecret := false, false, false
		for _, f := range members {
			anyNew = anyNew || f.IsNewCode
			anySecurity = anySecurity || f.IsSecurity()
			anySecret = anySecret || f.IsSecret()
			if r := f.Severity.Rank(); r > bestRank {
				best, bestRank = f.Severity, r
			}
			if f.Suppressed == nil {
				allSuppressed = false
			}
		}
		firstWinner := true
		for _, f := range members {
			if f.EngineID != winner {
				dropped = append(dropped, f)
				continue
			}
			if firstWinner {
				f.Severity = best
				f.IsNewCode = anyNew
				f.Security, f.Secret = anySecurity, anySecret
				if !allSuppressed {
					f.Suppressed = nil
				}
				firstWinner = false
			}
			kept = append(kept, f)
		}
	}
	totalSort(kept)
	totalSort(dropped)
	return kept, dropped
}

// totalSort adds a deterministic tie-breaker to model.SortFindings' public
// ordering without changing that package's ordering contract.
func totalSort(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		switch {
		case a.Location.Path != b.Location.Path:
			return a.Location.Path < b.Location.Path
		case a.Location.StartLine != b.Location.StartLine:
			return a.Location.StartLine < b.Location.StartLine
		case a.Location.StartColumn != b.Location.StartColumn:
			return a.Location.StartColumn < b.Location.StartColumn
		case a.EngineID != b.EngineID:
			return a.EngineID < b.EngineID
		case a.EngineRuleID != b.EngineRuleID:
			return a.EngineRuleID < b.EngineRuleID
		case a.Message != b.Message:
			return a.Message < b.Message
		}
		aj, _ := json.Marshal(a)
		bj, _ := json.Marshal(b)
		return string(aj) < string(bj)
	})
}
