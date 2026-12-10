package mdsafe

import (
	"strings"
	"testing"
)

func TestPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"a/b.go", "`a/b.go`"},
		{"my file.go", "`my file.go`"},
		{"a`b", "`` a`b ``"},
		{"a``b", "``` a``b ```"},
		{"a```b`c", "```` a```b`c ````"},
		{"`a", "`` `a ``"},
		{"a`", "`` a` ``"},
		{" a ", "`  a  `"},
		{"@u/#1/deadbeefcafe/http:x/<b>", "`@u/#1/deadbeefcafe/http:x/<b>`"},
		{"a|b", "`a\\|b`"},
		{"", "(invalid path)"},
		{"a\nb", "(invalid path)"},
		{"a\tb", "(invalid path)"},
		{"a\x00b", "(invalid path)"},
		{"a\u202eb", "(invalid path)"},
		{"a\u2028b", "(invalid path)"},
		{"a\xffb", "(invalid path)"},
		{`a\|b`, "(invalid path)"},
	} {
		if got := Path(tc.in).String(); got != tc.want {
			t.Errorf("Path(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidRepoPath(t *testing.T) {
	for _, p := range []string{"a", "a/b.go", "..a/b..", "dir/ünï.go", "a b", strings.Repeat("a", 1024)} {
		if !ValidRepoPath(p) {
			t.Errorf("ValidRepoPath(%q) = false", p)
		}
	}
	for _, p := range []string{"", "/a", "../a", "a/..", "a/../b", "./x", "a/./b", "a//b", "a/", `a\b`, "a\x00", "a\nb", "a\u202eb", "a\xff", strings.Repeat("a", 1025)} {
		if ValidRepoPath(p) {
			t.Errorf("ValidRepoPath(%q) = true", p)
		}
	}
}

func FuzzPath(f *testing.F) {
	for _, s := range []string{"a/b", "`", "``a`", "@a#1", "a|b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := Path(in).String()
		if strings.Contains(out, "\u2060") || strings.ContainsAny(out, "\n\r") {
			t.Errorf("Path(%q) = %q", in, out)
		}
		if out == "(invalid path)" {
			return
		}
		fence := out[:len(out)-len(strings.TrimLeft(out, "`"))]
		inner := out[len(fence) : len(out)-len(fence)]
		if !strings.HasSuffix(out, fence) || strings.Contains(inner, fence) {
			t.Errorf("Path(%q) = %q: the span can end early", in, out)
		}
	})
}
