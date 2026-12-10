// Package model holds the scanner's internal data types. Every engine adapter
// and importer produces these types, and the gate, the reports and the bundle
// writer consume them. The field names follow docs/bundle-format-v1.md.
//
// The package has no behaviour beyond small helpers and imports nothing
// outside the standard library, so every scanner package can depend on it.
package model

import "sort"

// Severity is the normalised severity of a finding.
type Severity string

const (
	SeverityBlocker  Severity = "blocker"
	SeverityCritical Severity = "critical"
	SeverityMajor    Severity = "major"
	SeverityMinor    Severity = "minor"
	SeverityInfo     Severity = "info"
)

// Rank orders severities: a higher rank is more severe. An unknown severity
// has rank 0.
func (s Severity) Rank() int {
	switch s {
	case SeverityBlocker:
		return 5
	case SeverityCritical:
		return 4
	case SeverityMajor:
		return 3
	case SeverityMinor:
		return 2
	case SeverityInfo:
		return 1
	}
	return 0
}

// Valid reports whether s is one of the five known severities.
func (s Severity) Valid() bool { return s.Rank() > 0 }

// Location is a region of one file. Lines and columns are 1-based. StartLine
// 0 means the finding is about the whole file. EndLine, StartColumn and
// EndColumn are 0 when unknown.
type Location struct {
	Path        string `json:"path"` // repo-relative, "/" separators, no leading "./"
	StartLine   int    `json:"start_line"`
	StartColumn int    `json:"start_column,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	EndColumn   int    `json:"end_column,omitempty"`
	// Logical is a fully qualified logical name such as "pkg@1.2.3" for a
	// finding with no file in the checkout (a dependency scanner). Empty for
	// file findings.
	Logical string `json:"logical,omitempty"`
}

// SecondaryLocation is a related location with its own message.
type SecondaryLocation struct {
	Location
	Message string `json:"message,omitempty"`
}

// Suppression records that a finding was suppressed at its source.
type Suppression struct {
	Kind   string `json:"kind"` // "inline" or "engine"
	Reason string `json:"reason,omitempty"`
}

// Finding is one result of one engine.
type Finding struct {
	EngineID           string              `json:"engine_id"`
	EngineRuleID       string              `json:"engine_rule_id"`
	CanonicalRuleID    string              `json:"canonical_rule_id,omitempty"`
	Location           Location            `json:"location"`
	SecondaryLocations []SecondaryLocation `json:"secondary_locations,omitempty"`
	LineHash           string              `json:"line_hash,omitempty"`
	BlockHash          string              `json:"block_hash,omitempty"`
	Fingerprints       map[string]string   `json:"fingerprints,omitempty"`
	Message            string              `json:"message"`
	Severity           Severity            `json:"severity,omitempty"`
	IsNewCode          bool                `json:"is_new_code"`
	Suppressed         *Suppression        `json:"suppressed,omitempty"`
	// Security marks a finding its source labelled as security relevant, and
	// Secret one that reports a credential. Read them through IsSecurity and
	// IsSecret, which also know the engines that report nothing else. Neither is
	// part of the bundle format.
	Security bool `json:"-"`
	Secret   bool `json:"-"`
}

// IsSecret reports whether the finding is about a leaked credential.
func (f Finding) IsSecret() bool { return f.Secret || f.EngineID == "gitleaks" }

// IsSecurity reports whether the finding is security relevant. Every secret is.
func (f Finding) IsSecurity() bool {
	return f.Security || f.IsSecret() || f.EngineID == "bandit" || f.EngineID == "gosec"
}

// SortFindings sorts findings into a stable, deterministic order: path, start
// line, start column, engine, engine rule, message.
func SortFindings(fs []Finding) {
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
		}
		return a.Message < b.Message
	})
}

// FileCoverage is the line and branch coverage of one file.
type FileCoverage struct {
	Path string `json:"path"` // repo-relative, "/" separators
	// Lines maps a 1-based line number to its hit count. A line that is absent
	// is not coverable (blank, comment, declaration).
	Lines map[int]int `json:"lines"`
	// Branches maps a 1-based line number to the branch counts on that line.
	Branches map[int]BranchCount `json:"branches,omitempty"`
}

// BranchCount is the number of branches on a line and how many were taken.
type BranchCount struct {
	Total   int `json:"total"`
	Covered int `json:"covered"`
}

// Coverage is the coverage of a set of files, keyed by repo-relative path.
type Coverage map[string]*FileCoverage

// LineSet is a set of 1-based line numbers per repo-relative file path. It is
// used for the new-code (changed lines) set. A present path with a nil set
// includes every positive line. A present path with an empty set was touched
// (added, renamed, copied, type change) without a specific new line.
type LineSet map[string]map[int]struct{}

// Has reports whether the set contains the line of the file.
func (s LineSet) Has(path string, line int) bool {
	lines, exists := s[path]
	if exists && lines == nil {
		return line > 0
	}
	_, ok := lines[line]
	return ok
}

// Intersects reports whether any line within the inclusive range is present.
// It is the single new-code rule for findings. A start of zero or less means
// the finding names no line (a path-only finding, or a missing region): it is
// about the whole file and intersects whenever the path is present at all.
func (s LineSet) Intersects(path string, start, end int) bool {
	lines, exists := s[path]
	if start <= 0 {
		return exists
	}
	if exists && lines == nil {
		return true
	}
	end = max(start, end)
	for line := range lines {
		if start <= line && line <= end {
			return true
		}
	}
	return false
}

// Add puts the line of the file into the set.
func (s LineSet) Add(path string, line int) {
	m, exists := s[path]
	if exists && m == nil {
		return
	}
	if !exists {
		m = make(map[int]struct{})
		s[path] = m
	}
	m[line] = struct{}{}
}
