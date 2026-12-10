package mdsafe

import (
	"strings"
	"testing"
)

// visible removes the joiners the breaker inserts, leaving the escaping.
func visible(s string) string { return strings.ReplaceAll(s, "\u2060", "") }

func TestTextCleans(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain words", "plain words"},
		{"a\x00b\x1bc\x7fd", "abcd"},
		{"a\u202eb\u2066c\u200bd\u200de\ufefff\u2060g", "abcdefg"},
		{"a\U000E0041b", "ab"},
		{"a\xff\xfeb", "ab"},
		{"  a \t\r\n\v\f b\u2028c\u2029d\u0085e\u00a0f  ", "a b c d e f"},
		{"", ""},
		{"héllo 日本 🎉", "héllo 日本 🎉"},
	} {
		for _, d := range []Dialect{GFM, ADO} {
			if got := Text(tc.in, d).String(); got != tc.want {
				t.Errorf("Text(%q, %v) = %q, want %q", tc.in, d, got, tc.want)
			}
		}
	}
}

func TestTextEscapesPunctuation(t *testing.T) {
	for _, c := range "\\`*_{}[]()+-.!|~:#$^=" {
		got := visible(Text("a"+string(c)+"b", GFM).String())
		if want := "a\\" + string(c) + "b"; got != want {
			t.Errorf("Text(%q) = %q, want %q", c, got, want)
		}
	}
}

func TestTextEncodesHTML(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"<!--", `&lt;\!\-\-`},
		{"-->", `\-\-&gt;`},
		{"<script>", `&lt;script&gt;`},
		{"<img src=x onerror>", `&lt;img src\=x onerror&gt;`},
		{`a&b"c'd`, `a&amp;b&quot;c&#39;d`},
		{"&lt;", `&amp;lt;`},
	} {
		if got := visible(Text(tc.in, GFM).String()); got != tc.want {
			t.Errorf("Text(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

var hostile = []string{
	"<script>alert(1)</script>", "[click](https://evil.example)", "![i](http://evil.example/x.png)",
	"a|b|c", "`code`", "```\nfence\n```", "line1\n\n# heading", "- item\n> quote",
	"<!-- gatelo:summary v1 -->", "<a href=x>y</a>", "x\r\n| a | b |", "[ref]: http://evil.example",
	"\\[escaped\\](x)", "$`x`$",
}

func TestTextNeverEmitsStructure(t *testing.T) {
	for _, in := range hostile {
		for _, d := range []Dialect{GFM, ADO} {
			out := Text(in, d).String()
			if strings.ContainsAny(out, "<>\n\r") {
				t.Errorf("Text(%q) = %q has a raw angle bracket or newline", in, out)
			}
			for _, c := range "[]`|" {
				for i, r := range out {
					if r == c && backslashes(out[:i])%2 == 0 {
						t.Errorf("Text(%q) = %q has an unescaped %q", in, out, c)
					}
				}
			}
		}
	}
}

func backslashes(s string) int { return len(s) - len(strings.TrimRight(s, `\`)) }

func TestPlain(t *testing.T) {
	for _, tc := range []struct {
		in   string
		max  int
		want string
	}{
		{"a\n\tb\u202e <c> [d](e)", 100, "a b <c> [d](e)"},
		{"abcdef", 6, "abcdef"},
		{"abcdefg", 6, "abcde…"},
		{"🎉🎉🎉", 5, "🎉🎉…"},
		{"abc", 0, ""},
	} {
		if got := Plain(tc.in, tc.max); got != tc.want {
			t.Errorf("Plain(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}
