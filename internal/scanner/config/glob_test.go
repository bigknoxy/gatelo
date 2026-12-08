package config

import (
	"strings"
	"testing"
	"time"
)

func TestMatch(t *testing.T) {
	tests := []struct {
		pat, path string
		want      bool
	}{
		{"**/x", "x", true},
		{"**/x", "a/x", true},
		{"**/x", "a/b/c/x", true},
		{"**/x", "a/b/c/y", false},
		{"**/x", "x/y", false},
		{"a/**", "a", true},
		{"a/**", "a/b", true},
		{"a/**", "a/b/c", true},
		{"a/**", "b/a", false},
		{"a/**/b", "a/b", true},
		{"a/**/b", "a/x/b", true},
		{"a/**/b", "a/x/y/b", true},
		{"a/**/b", "a/x/y", false},
		{"a/**/b", "x/a/b", false},
		{"**", "", true},
		{"**", "a", true},
		{"**", "a/b/c", true},
		{"*.go", "main.go", true},
		{"*.go", "pkg/main.go", false},
		{"*.go", "main.rs", false},
		{"**/*.go", "pkg/x/main.go", true},
		{"**/*.go", "main.go", true},
		{"a?c", "abc", true},
		{"a?c", "a/c", false},
		{"[ab].txt", "a.txt", true},
		{"[ab].txt", "c.txt", false},
		{"[^a]x", "bx", true},
		{"vendor/**", "vendor/github.com/x/y.go", true},
		{"**/*.generated.cs", "src/A.generated.cs", true},
		{"a**b", "axxb", true}, // not a whole segment: acts like "*"
		{"a**b", "a/b", false},
		{"**/**/**/x", "a/b/x", true},
		{"a", "a/b", false},
		{"a/b", "a", false},
		{"", "", true},
	}
	for _, tc := range tests {
		got, err := Match(tc.pat, tc.path)
		if err != nil {
			t.Errorf("Match(%q,%q) error: %v", tc.pat, tc.path, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Match(%q,%q)=%v want %v", tc.pat, tc.path, got, tc.want)
		}
	}
}

func TestMatchInvalid(t *testing.T) {
	for _, pat := range []string{"[", "a/[b", "[]a]x/y/z/[", "**/[a-", "a\\"} {
		for _, p := range []string{"", "zzz", "a/b"} {
			if _, err := Match(pat, p); err == nil {
				t.Errorf("Match(%q,%q): want error", pat, p)
			}
		}
	}
}

func TestMatchNotExponential(t *testing.T) {
	pat := strings.Repeat("**/", 60) + "x"
	path := strings.Repeat("a/", 90) + "y"
	start := time.Now()
	ok, err := Match(pat, path)
	if err != nil || ok {
		t.Fatalf("got %v %v", ok, err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("too slow: %v", d)
	}
}

func FuzzMatch(f *testing.F) {
	f.Add("**/x", "a/b/x")
	f.Add("a/**/b", "a/b")
	f.Add("[", "a")
	f.Add("**/**/**/**/x", "a/a/a/a/a/y")
	f.Add("*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaa")
	f.Fuzz(func(t *testing.T, pat, p string) {
		if len(pat) > 200 {
			pat = pat[:200]
		}
		if len(p) > 200 {
			p = p[:200]
		}
		// Fuzz workers share the CPU, so a single slow sample can be scheduler
		// noise; a real super-linear case stays slow on every attempt.
		var d time.Duration
		for try := 0; try < 3; try++ {
			start := time.Now()
			_, _ = Match(pat, p)
			if d = time.Since(start); d <= 100*time.Millisecond {
				return
			}
		}
		t.Fatalf("Match(%q,%q) took %v on 3 attempts", pat, p, d)
	})
}
