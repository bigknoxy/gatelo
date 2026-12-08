package model

import "testing"

func TestLineSetIntersects(t *testing.T) {
	lines := LineSet{"converted.txt": nil, "touched.pfx": {}}
	lines.Add("sample.txt", 3)
	for _, tc := range []struct {
		path       string
		start, end int
		want       bool
	}{
		{"sample.txt", 1, 4, true},
		{"sample.txt", 1, 2, false},
		{"sample.txt", 3, 0, true},
		{"sample.txt", 4, 8, false},
		{"converted.txt", 4, 8, true},
		{"unknown.txt", 1, 4, false},
		// A finding without a line is new when its path is touched at all.
		{"sample.txt", 0, 0, true},
		{"converted.txt", 0, 0, true},
		{"touched.pfx", 0, 0, true},
		{"touched.pfx", -1, 0, true},
		{"touched.pfx", 1, 4, false},
		{"unknown.txt", 0, 0, false},
		{"unknown.txt", -1, 0, false},
	} {
		if got := lines.Intersects(tc.path, tc.start, tc.end); got != tc.want {
			t.Errorf("Intersects(%q, %d, %d) = %t, want %t", tc.path, tc.start, tc.end, got, tc.want)
		}
	}
}
