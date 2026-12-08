package tracking

import (
	"strings"
	"testing"
)

func TestLineHash(t *testing.T) {
	base := LineHash("foo(bar)")
	if len(base) != 32 {
		t.Fatalf("want 32 hex chars, got %q", base)
	}
	same := []string{"  foo(bar)", "foo( bar )\t", "f o o(b ar)\r\n", "　foo(bar)"}
	for _, s := range same {
		if got := LineHash(s); got != base {
			t.Errorf("LineHash(%q) = %s, want %s", s, got, base)
		}
	}
	if LineHash("foo(baz)") == base {
		t.Error("different content must hash differently")
	}
	for _, s := range []string{"", "   ", "\t\n", "  "} {
		if got := LineHash(s); got != "" {
			t.Errorf("LineHash(%q) = %q, want empty", s, got)
		}
	}
	if HashVersion != 1 {
		t.Error("HashVersion changed: hashes are incompatible, update fixtures deliberately")
	}
}

func TestLineHashGolden(t *testing.T) {
	// sha256("abc")[:16] = ba7816bf8f01cfea414140de5dae2223
	if got := LineHash(" a b c "); got != "ba7816bf8f01cfea414140de5dae2223" {
		t.Errorf("golden mismatch: %s", got)
	}
}

func TestBlockHash(t *testing.T) {
	lines := strings.Split("a\nb\nc\nd\ne\nf\ng", "\n")
	tests := []struct {
		name string
		idx  int
		want string // expected equals BlockHash of this literal window joined
	}{
		{"middle", 3, "b\nc\nd\ne\nf"},
		{"clip start", 0, "a\nb\nc"},
		{"clip start 1", 1, "a\nb\nc\nd"},
		{"clip end", 6, "e\nf\ng"},
	}
	for _, tc := range tests {
		got := BlockHash(lines, tc.idx)
		if want := digest(tc.want); got != want {
			t.Errorf("%s: got %s want %s", tc.name, got, want)
		}
	}
	for _, idx := range []int{-1, 7, 100} {
		if BlockHash(lines, idx) != "" {
			t.Errorf("idx %d should be empty", idx)
		}
	}
	if BlockHash(nil, 0) != "" {
		t.Error("empty file")
	}
	if BlockHash([]string{"  ", "", "\t"}, 1) != "" {
		t.Error("all-whitespace window should be empty")
	}
	// Empty lines are skipped and whitespace ignored.
	a := BlockHash([]string{"x", "", "y", "  z  ", "q"}, 2)
	b := BlockHash([]string{"x", "y", "z", "q"}, 1)
	if a == "" || a != b {
		t.Errorf("blank-skipping/whitespace: %q vs %q", a, b)
	}
	// A change outside the window does not alter the hash; inside it does.
	l2 := slicesClone(lines)
	l2[0] = "CHANGED"
	if BlockHash(l2, 5) != BlockHash(lines, 5) {
		t.Error("line 0 is outside window of idx 5")
	}
	if BlockHash(l2, 2) == BlockHash(lines, 2) {
		t.Error("line 0 is inside window of idx 2")
	}
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }
