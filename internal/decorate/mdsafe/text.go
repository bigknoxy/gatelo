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

// Text escapes untrusted prose into one line of inert Markdown.
func Text(s string, _ Dialect) Fragment {
	var b strings.Builder
	for _, r := range clean(s) {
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
	}
	return Fragment{b.String()}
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
