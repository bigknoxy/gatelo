package mdsafe

import (
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Dialect is the Markdown renderer a fragment is written for. Both dialects
// escape the same way today.
type Dialect int

// Dialects.
const (
	GFM Dialect = iota // GitHub flavoured Markdown
	ADO                // Azure DevOps pull request Markdown
)

// Fragment is Markdown that is safe to post.
type Fragment struct{ s string }

// String returns the Markdown of f.
func (f Fragment) String() string { return f.s }

// escaped lists the ASCII punctuation that gets a backslash.
const escaped = "\\`*_{}[]()+-.!|~:#$^="

// wordJoiner is invisible and stops a renderer from reading the characters on
// both sides as one link, mention or reference. clean removes it from input,
// so every joiner in the output was put there by Text.
const wordJoiner = "\u2060"

// hexRun is the longest run of hex digits that is not linked as a commit id.
const hexRun = 6

// Text escapes untrusted prose into one line of inert Markdown. Joiners go
// after "@", "#", "!", ":" and the dash of "GH-", before the dot of "www.", and
// after every sixth digit of a longer hex run.
func Text(s string, _ Dialect) Fragment {
	s = clean(s)
	var b strings.Builder
	run := 0 // hex digits written since the last break
	for i, r := range s {
		if isHex(r) {
			if run == hexRun {
				b.WriteString(wordJoiner)
				run = 0
			}
			run++
		} else {
			run = 0
		}
		if r == '.' && hasSuffixFold(s[:i], "www") {
			b.WriteString(wordJoiner)
		}
		switch {
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '&':
			b.WriteString("&amp;")
		case r == '"':
			b.WriteString("&quot;")
		case r == '\'':
			b.WriteString("&#39;")
		case strings.ContainsRune(escaped, r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
		if strings.ContainsRune("@#!:", r) || (r == '-' && isGH(s[:i])) {
			b.WriteString(wordJoiner)
		}
	}
	return Fragment{b.String()}
}

func isHex(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func hasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// isGH reports whether s ends in the word "GH", as in the reference "GH-12".
func isGH(s string) bool {
	if !hasSuffixFold(s, "gh") {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:len(s)-2])
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

// Plain cleans untrusted text for a field that is not rendered as Markdown,
// such as an annotation message or a status description. The result is one
// line of at most max UTF-16 units.
func Plain(s string, max int) string {
	s = clean(s)
	if measure(s, UTF16) <= max {
		return s
	}
	n := 0
	for i, r := range s {
		n += utf16.RuneLen(r)
		if n > max-1 {
			if max < 1 {
				return ""
			}
			return s[:i] + "…"
		}
	}
	return s
}

// hidden reports whether r has no visible form and can hide or reorder text.
func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) ||
		(r >= 0xE0000 && r <= 0xE0FFF) // tag characters, assigned or not
}

// clean removes invalid UTF-8 and hidden characters and collapses every run of
// white space to one space.
func clean(s string) string {
	var b strings.Builder
	space := false
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		switch {
		case r == utf8.RuneError && size == 1:
		case unicode.IsSpace(r):
			space = true
		case hidden(r):
		default:
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteRune(r)
		}
	}
	return b.String()
}
