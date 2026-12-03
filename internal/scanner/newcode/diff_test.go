package newcode

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

func linesOf(s model.LineSet, p string) []int {
	var out []int
	for l := range s[p] {
		out = append(out, l)
	}
	sort.Ints(out)
	return out
}

func mustParse(t *testing.T, patch string) model.LineSet {
	t.Helper()
	s, err := ParseDiff(strings.NewReader(patch))
	if err != nil {
		t.Fatalf("ParseDiff: %v", err)
	}
	return s
}

func TestParseDiffBasic(t *testing.T) {
	patch := `diff --git a/a.go b/a.go
index 111..222 100644
--- a/a.go
+++ b/a.go
@@ -2 +2,2 @@ func x() {
-old
+new1
+new2
@@ -10,2 +11,0 @@
-gone1
-gone2
@@ -20,0 +20 @@
+added
\ No newline at end of file
diff --git a/new.txt b/new.txt
new file mode 100644
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,3 @@
+a
+b
+c
diff --git a/dead.txt b/dead.txt
deleted file mode 100644
--- a/dead.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
`
	s := mustParse(t, patch)
	if got := linesOf(s, "a.go"); !reflect.DeepEqual(got, []int{2, 3, 20}) {
		t.Errorf("a.go = %v", got)
	}
	if got := linesOf(s, "new.txt"); !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Errorf("new.txt = %v", got)
	}
	if _, ok := s["dead.txt"]; ok || len(s) != 2 {
		t.Errorf("unexpected keys: %v", s)
	}
}

func TestParseDiffIgnoredNoise(t *testing.T) {
	patch := `diff --git a/bin.png b/bin.png
index 1..2 100644
Binary files a/bin.png and b/bin.png differ
diff --git a/b2 b/b2
index 1..2 100644
GIT binary patch
literal 10
Jc${NkU|;|M00IO
diff --git a/x.sh b/x.sh
old mode 100644
new mode 100755
diff --git a/o.txt b/n.txt
similarity index 100%
rename from o.txt
rename to n.txt
`
	s := mustParse(t, patch)
	if len(s) != 0 {
		t.Errorf("want empty, got %v", s)
	}
}

func TestParseDiffRenameWithEdit(t *testing.T) {
	patch := `diff --git a/old.txt b/new.txt
similarity index 80%
rename from old.txt
rename to new.txt
index 1..2 100644
--- a/old.txt
+++ b/new.txt
@@ -3 +3 @@
-x
+y
`
	s := mustParse(t, patch)
	if got := linesOf(s, "new.txt"); !reflect.DeepEqual(got, []int{3}) || len(s) != 1 {
		t.Errorf("got %v", s)
	}
}

func TestParseDiffQuotedAndSpacePaths(t *testing.T) {
	patch := "diff --git \"a/sp\\303\\244ce\\t.go\" \"b/sp\\303\\244ce\\t.go\"\n" +
		"--- \"a/sp\\303\\244ce\\t.go\"\n" +
		"+++ \"b/sp\\303\\244ce\\t.go\"\n" +
		"@@ -1 +1 @@\n-a\n+b\n" +
		"diff --git a/has space.txt b/has space.txt\n" +
		"--- a/has space.txt\t\n" +
		"+++ b/has space.txt\t\n" +
		"@@ -4,0 +5 @@\n+z\n" +
		"diff --git a/q b/q\n" +
		"+++ \"b/a\\\"b\\\\c\\nd\\a\\b\\f\\r\\v\"\n" +
		"@@ -1 +1 @@\n-a\n+b\n"
	s := mustParse(t, patch)
	if !s.Has("späce\t.go", 1) {
		t.Errorf("quoted path missing: %v", s)
	}
	if !s.Has("has space.txt", 5) {
		t.Errorf("space path missing: %v", s)
	}
	if !s.Has("a\"b\\c\nd\a\b\f\r\v", 1) {
		t.Errorf("escape path missing: %v", s)
	}
}

func TestParseDiffContentLooksLikeHeader(t *testing.T) {
	patch := `diff --git a/f.txt b/f.txt
--- a/f.txt
+++ b/f.txt
@@ -1,2 +1,3 @@
-++ a/old
-x
+++ b/evil
+@@ -1 +1 @@
+--- a/y
`
	s := mustParse(t, patch)
	if _, ok := s["evil"]; ok {
		t.Fatalf("evil path leaked: %v", s)
	}
	if got := linesOf(s, "f.txt"); !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Errorf("f.txt = %v", got)
	}
	if len(s) != 1 {
		t.Errorf("keys: %v", s)
	}
}

func TestParseDiffContextLines(t *testing.T) {
	patch := "diff --git a/c b/c\n--- a/c\n+++ b/c\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n\n\\ No newline at end of file\n"
	s := mustParse(t, patch)
	if got := linesOf(s, "c"); !reflect.DeepEqual(got, []int{2}) {
		t.Errorf("got %v", got)
	}
}

func TestParseDiffHunkEndsEarly(t *testing.T) {
	// body shorter than declared counts: next header must still be parsed
	patch := "diff --git a/a b/a\n+++ b/a\n@@ -1,0 +1,5 @@\n+x\ndiff --git a/b b/b\n+++ b/b\n@@ -1 +1 @@\n-q\n+r\n"
	s := mustParse(t, patch)
	if !s.Has("a", 1) || !s.Has("b", 1) {
		t.Errorf("got %v", s)
	}
}

func TestParseDiffExtraPlusAfterHunkIsHeader(t *testing.T) {
	patch := "+++ b/a\n@@ -0,0 +1 @@\n+x\n+++ b/zzz\n@@ -0,0 +4 @@\n+q\n"
	s := mustParse(t, patch)
	if !s.Has("a", 1) || !s.Has("zzz", 4) {
		t.Errorf("got %v", s)
	}
}

func TestParseDiffMalformed(t *testing.T) {
	cases := map[string]string{
		"no ranges":       "+++ b/a\n@@ nope @@\n",
		"bad number":      "+++ b/a\n@@ -1 +x @@\n",
		"missing plus":    "+++ b/a\n@@ -1,2 3 @@\n",
		"missing minus":   "+++ b/a\n@@ 1 +3 @@\n",
		"no closing":      "+++ b/a\n@@ -1 +3\n",
		"combined":        "+++ b/a\n@@@ -1 -1 +3 @@@\n",
		"empty count":     "+++ b/a\n@@ -1, +3 @@\n",
		"huge":            "+++ b/a\n@@ -1 +3,99999999999999999999 @@\n",
		"zero start":      "+++ b/a\n@@ -1 +0,2 @@\n",
		"empty num":       "+++ b/a\n@@ - +3 @@\n",
		"absolute":        "+++ /etc/passwd\n",
		"abs after b":     "+++ b//etc/passwd\n",
		"dotdot":          "+++ b/../x\n",
		"dotdot mid":      "+++ b/a/../../x\n",
		"quoted dotdot":   "+++ \"b/..\\057x\"\n",
		"empty path":      "+++ b/\n",
		"bad quote":       "+++ \"b/abc\n",
		"dangling esc":    "+++ \"b/abc\\\"\n",
		"unknown esc":     "+++ \"b/a\\qb\"\n",
		"short octal":     "+++ \"b/a\\30\"\n",
		"bad octal":       "+++ \"b/a\\389\"\n",
		"unescaped quote": "+++ \"b/a\"b\"\n",
		"NUL":             "+++ \"b/a\\000b\"\n",
	}
	for name, p := range cases {
		if _, err := ParseDiff(strings.NewReader(p)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	_, err := ParseDiff(strings.NewReader("diff --git a/x b/x\n+++ b/x\n\n@@ bad\n"))
	if err == nil || !strings.Contains(err.Error(), "line 4") {
		t.Errorf("want line 4 in error, got %v", err)
	}
}

func TestParseDiffLongLine(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	patch := "diff --git a/l b/l\n+++ b/l\n@@ -0,0 +1,2 @@\n+" + long + "\n+short\n" +
		"diff --git a/m b/m\n+++ b/m\n@@ -1 +1 @@\n-" + long + "\n+y"
	s := mustParse(t, patch)
	if !s.Has("l", 1) || !s.Has("l", 2) || !s.Has("m", 1) {
		t.Errorf("got %v", s)
	}
}

func TestParseDiffEmptyAndNoTrailingNewline(t *testing.T) {
	if s := mustParse(t, ""); len(s) != 0 {
		t.Error("expected empty")
	}
	if s := mustParse(t, "+++ b/a\n@@ -0,0 +1 @@\n+x"); !s.Has("a", 1) {
		t.Error("missing line without trailing newline")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errTest }

var errTest = &testErr{}

type testErr struct{}

func (*testErr) Error() string { return "boom" }

func TestParseDiffReadError(t *testing.T) {
	if _, err := ParseDiff(errReader{}); err == nil {
		t.Error("expected read error")
	}
}

func FuzzParseDiff(f *testing.F) {
	f.Add("diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1,2 @@\n-x\n+y\n+z\n")
	f.Add("+++ \"b/sp\\303\\244ce\"\n@@ -0,0 +1 @@\n+x\n")
	f.Add("+++ b/evil\n@@ -1,2 +1,3 @@\n+++ b/evil2\n-a\n+b\n")
	f.Add("+++ /dev/null\n@@ -1 +0,0 @@\n-a\n")
	f.Add("+++ b/../x\n")
	f.Fuzz(func(t *testing.T, in string) {
		s, err := ParseDiff(strings.NewReader(in))
		if err != nil {
			return
		}
		for p, m := range s {
			if p == "" || strings.HasPrefix(p, "/") {
				t.Fatalf("bad key %q", p)
			}
			for _, seg := range strings.Split(p, "/") {
				if seg == ".." {
					t.Fatalf("dotdot key %q", p)
				}
			}
			for l := range m {
				if l < 1 {
					t.Fatalf("line %d", l)
				}
			}
		}
	})
}
