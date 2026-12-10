package mdsafe

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// invalidPath replaces a path that cannot be shown as it is.
const invalidPath = "(invalid path)"

// maxPathBytes is the longest path that ValidRepoPath accepts.
const maxPathBytes = 1024

// printable reports whether s is valid UTF-8 with no hidden character.
func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, hidden) < 0
}

// Path shows a file path as an inline code span for a table cell. The path is
// not altered, so it can be copied: a code span neither links nor mentions. A
// path with a hidden character or a backslash is not shown at all. "|" is
// escaped because it splits a table row even inside a code span.
func Path(p string) Fragment {
	if p == "" || !printable(p) || strings.Contains(p, `\`) {
		return Fragment{invalidPath}
	}
	longest, run := 0, 0
	for _, r := range p {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	// A renderer strips one space from each end of a span that has both.
	if longest > 0 || (strings.HasPrefix(p, " ") && strings.HasSuffix(p, " ")) {
		p = " " + p + " "
	}
	return Fragment{fence + strings.ReplaceAll(p, "|", `\|`) + fence}
}

// ValidRepoPath reports whether p may be sent to an API as a path inside the
// repository: relative, "/" separated, with no "." or ".." segment.
func ValidRepoPath(p string) bool {
	if len(p) > maxPathBytes || !printable(p) || strings.Contains(p, `\`) {
		return false
	}
	segs := strings.Split(p, "/")
	return !slices.ContainsFunc(segs, func(s string) bool { return s == "" || s == "." || s == ".." })
}
