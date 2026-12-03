package config

import (
	"fmt"
	"path"
	"strings"
)

// Match reports whether the "/"-separated path matches pattern.
//
// Within one segment the syntax is that of path.Match (`*`, `?`, `[...]`,
// none of which crosses a "/"). A segment that is exactly `**` matches zero or
// more whole segments. A malformed pattern is an error even when the path
// would not have reached the malformed part.
//
// Matching is not exponential: it is a dynamic program over (pattern segment,
// path segment) pairs with a memo table, so each pair is evaluated at most
// once and the total cost is O(P*S) segment comparisons for P pattern and S
// path segments. Naive backtracking over `**` would be exponential for
// patterns such as `**/**/**/x`.
func Match(pattern, p string) (bool, error) {
	pat := strings.Split(pattern, "/")
	for _, seg := range pat {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return false, fmt.Errorf("invalid glob %q: %w", pattern, err)
		}
	}
	segs := strings.Split(p, "/")
	np, ns := len(pat), len(segs)
	// memo: 0 unknown, 1 true, 2 false.
	memo := make([]uint8, (np+1)*(ns+1))
	var m func(i, j int) bool
	m = func(i, j int) bool {
		k := i*(ns+1) + j
		if memo[k] != 0 {
			return memo[k] == 1
		}
		var res bool
		switch {
		case i == np:
			res = j == ns
		case pat[i] == "**":
			res = m(i+1, j) || (j < ns && m(i, j+1))
		default:
			if j < ns {
				ok, _ := path.Match(pat[i], segs[j]) // pattern already validated
				res = ok && m(i+1, j+1)
			}
		}
		if res {
			memo[k] = 1
		} else {
			memo[k] = 2
		}
		return res
	}
	return m(0, 0), nil
}
