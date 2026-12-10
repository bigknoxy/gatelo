package mdsafe

import (
	"strings"
	"testing"
)

func build(t *testing.T, b *Builder) (string, int) {
	t.Helper()
	s, n, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return s, n
}

func newBuilder(t *testing.T, limit int, u LenUnit) *Builder {
	t.Helper()
	b, err := NewBuilder(limit, u)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBuilderEmpty(t *testing.T) {
	if s, n := build(t, newBuilder(t, 100, Bytes)); s != "" || n != 0 {
		t.Errorf("Build = %q, %d", s, n)
	}
}

func TestBuilderParts(t *testing.T) {
	b := newBuilder(t, 1000, Bytes)
	b.Footer(Trusted("end"))
	b.Line(Trusted("# T"))
	if !b.Row(Trusted("| "), Int(7), Trusted(" | "), Text("a|b", GFM), Trusted(" |")) {
		t.Fatal("Row refused")
	}
	if s, n := build(t, b); s != "# T\n| 7 | a\\|b |\n\nend\n" || n != 0 {
		t.Errorf("Build = %q, %d", s, n)
	}
}

// The budget keeps room for the notice, so the row that exactly fills the rest
// fits and one byte more does not.
func TestBuilderBoundary(t *testing.T) {
	const limit = 200
	room := limit - reserved(Bytes)
	for _, over := range []int{0, 1} {
		b := newBuilder(t, limit, Bytes)
		ok := b.Row(Text(strings.Repeat("z", room-1+over), GFM))
		if ok != (over == 0) {
			t.Fatalf("over=%d: Row = %v", over, ok)
		}
		s, n := build(t, b)
		if n != over || len(s) > limit {
			t.Fatalf("over=%d: %d omitted, %d bytes", over, n, len(s))
		}
		if over == 1 && (strings.Contains(s, "z") || !strings.Contains(s, "…1 more findings not shown.")) {
			t.Errorf("Build = %q", s)
		}
	}
}

func TestBuilderCountsAndNeverCuts(t *testing.T) {
	b := newBuilder(t, 120, Bytes)
	b.Footer(Trusted("end"))
	const row = "twenty-byte-row-xyz"
	for range 50 {
		b.Row(Trusted(row))
	}
	// A short row after a refused one stays out, so the order is kept.
	if b.Row(Trusted("s")) {
		t.Error("a row was accepted after truncation")
	}
	s, n := build(t, b)
	kept := strings.Count(s, row+"\n")
	if len(s) > 120 || kept == 0 || kept+n != 51 || strings.Count(s, "twenty") != kept {
		t.Errorf("kept %d, omitted %d, %d bytes: %q", kept, n, len(s), s)
	}
	if !strings.HasSuffix(s, "\nend\n") {
		t.Errorf("footer lost: %q", s)
	}
}

func TestBuilderUTF16(t *testing.T) {
	row := Text(strings.Repeat("🎉", 40), GFM) // 160 bytes, 80 UTF-16 units
	limit := 82 + reserved(UTF16)
	if !newBuilder(t, limit, UTF16).Row(row) {
		t.Error("row does not fit in UTF-16 units")
	}
	if newBuilder(t, limit, Bytes).Row(row) {
		t.Error("row fits in bytes")
	}
	if newBuilder(t, limit-2, UTF16).Row(row) {
		t.Error("astral characters were counted once")
	}
}

func TestBuilderFailsClosed(t *testing.T) {
	if _, err := NewBuilder(10, Bytes); err == nil {
		t.Error("a limit below the notice was accepted")
	}
	long := Text(strings.Repeat("z", 300), GFM)
	b := newBuilder(t, 100, Bytes)
	b.Line(long)
	if s, _, err := b.Build(); err == nil || s != "" {
		t.Errorf("oversized required line: %q, %v", s, err)
	}
	b = newBuilder(t, 100, Bytes)
	b.Footer(long)
	if _, _, err := b.Build(); err == nil {
		t.Error("oversized footer was accepted")
	}
}
