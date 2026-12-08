package tracker

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path"
	"sort"
	"strings"

	"gatelo/internal/scanner/model"
)

// Key returns the deterministic tracker key of a finding: the hex SHA-256 of
// its engine, canonical rule, normalised path and identity.
//
// Identity is the first available of: the partial fingerprints (sorted by
// name), the line hash, the block hash. The line number never enters the key,
// so a finding that moves within a file keeps its key. Every field is length
// prefixed, so no two different field splits encode alike.
//
// A finding with a logical location (package@version, from a dependency
// scanner) adds one extra tagged field after the identity, so two such
// findings of one rule with no path and no fingerprints get different keys.
// The field is added only when the logical location is non-empty, so the key
// of every file-based finding is unchanged. It is added whenever it is set,
// not only for an empty path, so a finding keeps one key whether or not its
// manifest path resolves. A finding with neither a path, a logical location,
// fingerprints nor hashes still shares one key per rule.
func Key(f model.Finding) string {
	rule := f.CanonicalRuleID
	if rule == "" {
		rule = f.EngineRuleID
	}
	h := sha256.New()
	put := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	put(f.EngineID)
	put(rule)
	put(normPath(f.Location.Path))
	switch {
	case len(f.Fingerprints) > 0:
		put("fingerprint")
		names := make([]string, 0, len(f.Fingerprints))
		for k := range f.Fingerprints {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			put(k)
			put(f.Fingerprints[k])
		}
	case f.LineHash != "":
		put("line")
		put(f.LineHash)
	case f.BlockHash != "":
		put("block")
		put(f.BlockHash)
	default:
		put("none")
	}
	if f.Location.Logical != "" {
		put("logical")
		put(f.Location.Logical)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normPath(p string) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	return strings.TrimPrefix(path.Clean(p), "./")
}
