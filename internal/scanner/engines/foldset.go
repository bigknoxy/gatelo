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
	b.Grow(len(s))
	for _, r := range s {
		// SimpleFold orbits are short cycles back to r.
		minR := r
		for cur := unicode.SimpleFold(r); cur != r; cur = unicode.SimpleFold(cur) {
			if cur < minR {
				minR = cur
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

// foldSet records every path added to it as a tree of components keyed by
// their case-folded form, so two distinct paths that collide when case is
// ignored can be detected. Each component is folded and hashed once, so add
// costs time linear in the length of its path.
type foldSet struct {
	root foldNode
}

// foldNode is one path component: the exact spelling first seen for its
// folded form, and its children keyed by folded component.
type foldNode struct {
	exact string
	kids  map[string]*foldNode
}

// newFoldSet returns an empty, ready-to-use foldSet.
func newFoldSet() *foldSet {
	return &foldSet{}
}

// add records p, a clean slash-separated relative path. It returns an error
// wrapping ErrUnsafeArchive if any component-boundary prefix of p (for
// "a/b/c": "a", "a/b" and "a/b/c") case-folds to a prefix already recorded
// under a different exact spelling. Exact repeats are allowed, so archives may
// share directories.
func (s *foldSet) add(p string) error {
	n := &s.root
	end := 0
	for _, comp := range strings.Split(p, "/") {
		end += len(comp)
		f := foldName(comp)
		kid, ok := n.kids[f]
		switch {
		case !ok:
			if n.kids == nil {
				n.kids = map[string]*foldNode{}
			}
			kid = &foldNode{exact: comp}
			n.kids[f] = kid
		case kid.exact != comp:
			prefix := p[:end]
			other := p[:end-len(comp)] + kid.exact
			return fmt.Errorf("%w: %s collides with %s when case is ignored", ErrUnsafeArchive, clip(prefix), clip(other))
		}
		n = kid
		end++ // the slash
	}
	return nil
}
