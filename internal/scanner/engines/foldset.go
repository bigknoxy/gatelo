package engines

import (
	"fmt"
	"strings"
	"unicode"
)

// foldName returns s with every rune replaced by the smallest rune in its
// unicode.SimpleFold orbit. The orbit of a rune is the sequence produced by
// repeatedly applying unicode.SimpleFold until the value repeats (a fixed
// point or a cycle); the minimum rune of that sequence is the case-folded
// representative. This performs simple case folding: "K" (Kelvin sign U+212A)
// folds to "k", the Latin capital/lowercase digraphs ǅ/ǆ/Ǆ fold together, and
// "ß" stays distinct from "ss". Non-letter runes, including '/', are unchanged.
func foldName(s string) string {
	var b strings.Builder
	for _, r := range s {
		// Walk the SimpleFold orbit of r, keeping the minimum rune seen.
		minR := r
		cur := r
		seen := make(map[rune]struct{})
		for {
			if _, ok := seen[cur]; ok {
				break
			}
			seen[cur] = struct{}{}
			cur = unicode.SimpleFold(cur)
			if cur < minR {
				minR = cur
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

// foldSet records the first exact path seen for each case-folded path, so that
// two distinct paths which collide when case is ignored can be detected.
type foldSet struct {
	// m maps a case-folded path to the first exact path that folded to it.
	m map[string]string
}

// newFoldSet returns an empty, ready-to-use foldSet.
func newFoldSet() *foldSet {
	return &foldSet{m: make(map[string]string)}
}

// add records p, a clean slash-separated relative path, as unsafe if any of its
// component-boundary prefixes case-folds to a path already recorded under a
// different exact spelling. For "a/b/c" the prefixes "a", "a/b", and "a/b/c"
// are each checked; an exact repeat of a prefix is allowed. It returns an error
// wrapping ErrUnsafeArchive on collision.
func (s *foldSet) add(p string) error {
	parts := strings.Split(p, "/")
	var b strings.Builder
	for i, comp := range parts {
		if i > 0 {
			b.WriteByte('/')
		}
		b.WriteString(comp)

		prefix := b.String()
		f := foldName(prefix)
		if existing, ok := s.m[f]; ok && existing != prefix {
			return fmt.Errorf("%w: %q collides with %q when case is ignored", ErrUnsafeArchive, prefix, s.m[f])
		}
		s.m[f] = prefix
	}
	return nil
}
