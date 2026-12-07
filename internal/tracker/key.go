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
// Known gap: model.Finding has no logical location (package@version) field.
// A foreign SARIF finding with no file in the checkout therefore keys on
// engine, rule, empty path and whatever fingerprints or hashes it carries.
// Without any of those, all such findings of one rule share one key.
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
	return hex.EncodeToString(h.Sum(nil))
}

func normPath(p string) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	return strings.TrimPrefix(path.Clean(p), "./")
}
