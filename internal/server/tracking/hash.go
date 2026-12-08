// Package tracking implements the issue-tracking matcher: given the previous
// state of a branch's issues and the raw findings of a new analysis, it decides
// which findings are the same issue (stable Key), which are new, and which
// previous issues may be closed. It is pure: no I/O, no database.
package tracking

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
)

// HashVersion is the version of the LineHash/BlockHash algorithms. Scanners
// record it with each bundle; if it changes, hashes from different versions
// must not be compared. Bump it on ANY change to normalisation, window size,
// digest or truncation.
//
// Known limits of version 1 (fixing either one changes hashes, so it needs a
// version bump):
//   - Invalid UTF-8 bytes all normalise to U+FFFD, so two lines that differ
//     only in invalid bytes get the same hash.
//   - A leading byte order mark is not stripped, so the first line of a file
//     hashes differently with and without one.
const HashVersion = 1

// blockRadius is the number of lines on each side of the target line that
// make up the block window.
const blockRadius = 2

// normalize removes all Unicode whitespace from s.
func normalize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

// LineHash returns the hash of a source line with all Unicode whitespace
// removed: SHA-256, first 16 bytes, hex (32 characters). A line that is empty
// or whitespace-only returns "".
func LineHash(line string) string {
	n := normalize(line)
	if n == "" {
		return ""
	}
	return digest(n)
}

// BlockHash returns the hash of the block around the 0-based line idx: the
// normalised lines idx-2..idx+2 (clipped at the file bounds), empty ones
// skipped, joined with "\n". It returns "" if idx is out of range or the
// window has no non-whitespace content.
func BlockHash(lines []string, idx int) string {
	if idx < 0 || idx >= len(lines) {
		return ""
	}
	lo, hi := max(0, idx-blockRadius), min(len(lines)-1, idx+blockRadius)
	parts := make([]string, 0, hi-lo+1)
	for _, l := range lines[lo : hi+1] {
		if n := normalize(l); n != "" {
			parts = append(parts, n)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return digest(strings.Join(parts, "\n"))
}
