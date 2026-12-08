package tracker

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/model"
)

// Group kinds.
const (
	KindCVE     = "cve"
	KindRule    = "rule"
	KindSecret  = "secret"
	KindFinding = "finding"
)

// MaxGroupLocations caps the locations carried by a Group.
const MaxGroupLocations = 5

// secretEngines lists the engines whose findings are secret material. Their
// groups carry only rule, file and count.
var secretEngines = map[string]bool{"gitleaks": true}

// Location is a place a group occurs. Line is 0 for a whole-file finding.
type Location struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

// Group is one tracker item: findings that share a root cause. It never
// carries a message, snippet, fingerprint or hash, so a secret cannot leak
// through it. For a secret group Locations is empty and Title names only the
// rule and the file.
type Group struct {
	Key       string         `json:"key"`
	Title     string         `json:"title"`
	Kind      string         `json:"kind"`
	EngineID  string         `json:"engine_id"`
	RuleID    string         `json:"rule_id"`
	Path      string         `json:"path,omitempty"` // secret and cve groups
	Count     int            `json:"count"`
	Locations []Location     `json:"locations,omitempty"`
	Severity  model.Severity `json:"severity,omitempty"`
}

// GroupFindings groups findings for the tracker. by is config.GroupRootCause
// or config.GroupFinding; exclude lists engine IDs to drop. The result is
// sorted by Key and does not depend on the input order.
//
// A finding whose rule ID starts with "CVE-" or "GHSA-" is treated as a
// dependency CVE and grouped by engine, rule and manifest path. When the path
// is empty (a foreign SARIF finding with only a logical location) the logical
// location, package@version, stands in for the path in the key and title.
// Known gap: model.Finding has no separate ecosystem, package or
// fixed-version field; the logical name is the only package identity.
func GroupFindings(findings []model.Finding, by string, exclude []string) []Group {
	skip := make(map[string]bool, len(exclude))
	for _, e := range exclude {
		skip[e] = true
	}
	type acc struct {
		g    Group
		locs []Location
	}
	groups := map[string]*acc{}
	for _, f := range findings {
		if skip[f.EngineID] {
			continue
		}
		rule := f.CanonicalRuleID
		if rule == "" {
			rule = f.EngineRuleID
		}
		p := normPath(f.Location.Path)
		var g Group
		var key string
		switch {
		// Secret engines are checked first: in every mode a secret group carries
		// only rule, file and count, never a line, fingerprint-derived key or hash.
		case secretEngines[f.EngineID]:
			key = groupKey(KindSecret, f.EngineID, rule, p)
			g = Group{Kind: KindSecret, EngineID: f.EngineID, RuleID: rule, Path: p,
				Title: "Secret (" + rule + ") in " + p}
		case by == config.GroupFinding:
			key = Key(f)
			g = Group{Kind: KindFinding, EngineID: f.EngineID, RuleID: rule, Title: rule + " in " + p}
			if f.Location.StartLine > 0 {
				g.Title += ":" + strconv.Itoa(f.Location.StartLine)
			}
		case isCVE(f.EngineRuleID) || isCVE(rule):
			where := p
			if where == "" {
				where = f.Location.Logical
			}
			key = groupKey(KindCVE, f.EngineID, rule, where)
			g = Group{Kind: KindCVE, EngineID: f.EngineID, RuleID: rule, Path: where,
				Title: rule + " in " + where}
		default:
			key = groupKey(KindRule, f.EngineID, rule)
			g = Group{Kind: KindRule, EngineID: f.EngineID, RuleID: rule, Title: f.EngineID + ": " + rule}
		}
		a := groups[key]
		if a == nil {
			g.Key = key
			a = &acc{g: g}
			groups[key] = a
		}
		a.g.Count++
		if f.Severity.Rank() > a.g.Severity.Rank() {
			a.g.Severity = f.Severity
		}
		if a.g.Kind != KindSecret {
			a.locs = append(a.locs, Location{Path: p, Line: f.Location.StartLine})
		}
	}
	out := make([]Group, 0, len(groups))
	for _, a := range groups {
		sort.Slice(a.locs, func(i, j int) bool {
			if a.locs[i].Path != a.locs[j].Path {
				return a.locs[i].Path < a.locs[j].Path
			}
			return a.locs[i].Line < a.locs[j].Line
		})
		if len(a.locs) > MaxGroupLocations {
			a.locs = a.locs[:MaxGroupLocations]
		}
		a.g.Locations = a.locs
		out = append(out, a.g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func isCVE(id string) bool {
	id = strings.ToUpper(id)
	return strings.HasPrefix(id, "CVE-") || strings.HasPrefix(id, "GHSA-")
}

// groupKey hashes a kind tag and length-prefixed fields. No line number or
// finding identity enters it.
func groupKey(kind string, fields ...string) string {
	h := sha256.New()
	put := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	put("group")
	put(kind)
	for _, s := range fields {
		put(s)
	}
	return hex.EncodeToString(h.Sum(nil))
}
