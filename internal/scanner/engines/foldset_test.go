package engines

import (
	"errors"
	"testing"
)

func TestFoldNameAndSet(t *testing.T) {
	if foldName("Foo.PY") != foldName("foo.py") {
		t.Fatal("ascii case must fold")
	}
	if foldName("a/B") != foldName("A/b") || foldName("/") != "/" {
		t.Fatal("slashes kept, letters folded")
	}
	s := newFoldSet()
	if err := s.add("lib/Foo.py"); err != nil {
		t.Fatal(err)
	}
	if err := s.add("lib/Foo.py"); err != nil {
		t.Fatal("exact repeat is allowed (dirs shared across archives)")
	}
	if err := s.add("lib/foo.py"); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("want ErrUnsafeArchive, got %v", err)
	}
	if err := s.add("LIB/x.py"); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatal("directory component collision")
	}
	if err := s.add("lib/bar.py"); err != nil {
		t.Fatal(err)
	}
}
func TestFoldUnicodeAndPrefixes(t *testing.T) {
	if foldName("ǅ") != foldName("ǆ") || foldName("ǅ") != foldName("Ǆ") {
		t.Fatal("titlecase dz must fold with upper and lower")
	}
	if foldName("K") != foldName("k") { // Kelvin sign
		t.Fatal("kelvin sign must fold with k")
	}
	if foldName("ß") == foldName("ss") {
		t.Fatal("simple folding only: ß must not equal ss")
	}
	s := newFoldSet()
	for _, p := range []string{"pkg/a.py", "pkg/sub/b.py", "pkg/sub", "pkg"} {
		if err := s.add(p); err != nil {
			t.Fatalf("add %q: %v", p, err)
		}
	}
	err := s.add("PKG/sub/c.py")
	if !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("dir component collision: got %v", err)
	}
	if err := s.add("pkg/Sub2/x"); err != nil {
		t.Fatalf("distinct name: %v", err)
	}
	if !errors.Is(s.add("Pkg/sub2/y"), ErrUnsafeArchive) {
		t.Fatal("first component differs")
	}
	if !errors.Is(s.add("pkg/A.PY"), ErrUnsafeArchive) {
		t.Fatal("leaf collision")
	}
}
