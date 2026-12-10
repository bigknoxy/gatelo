package mdsafe

import (
	"html"
	"strings"
	"testing"
)

// wj marks, as "^" in the expectations below, where a joiner must be.
func wj(s string) string { return strings.ReplaceAll(s, "^", "\u2060") }

func TestBreaker(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"@user", `@^user`},
		{"@org/team", `@^org/team`},
		{"#12", `\#^12`},
		{"AB#123", `AB\#^123`},
		{"GH-12", `GH\-^12`},
		{"gh-12", `gh\-^12`},
		{"ugh-12", `ugh\-12`},
		{"!12", `\!^12`},
		{"org/repo#12", `org/repo\#^12`},
		{"https://x", `https\:^//x`},
		{"http://x", `http\:^//x`},
		{"www.x.com", `www^\.x\.com`},
		{"WWW.x", `WWW^\.x`},
		{"mailto:a@b", `mailto\:^a@^b`},
		{"abc123", `abc123`},
		{"abc1234", `abc123^4`},
		{"ABCdef1234", `ABCdef^1234`},
		{"0123456789abcdef0123456789abcdef01234567", `012345^6789ab^cdef01^234567^89abcd^ef0123^4567`},
		{"é1234567é", `é123456^7é`},
		{"see deadbeef.", `see deadbe^ef\.`},
	} {
		if got := Text(tc.in, GFM).String(); got != wj(tc.want) {
			t.Errorf("Text(%q) = %q, want %q", tc.in, got, wj(tc.want))
		}
	}
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return html.UnescapeString(b.String())
}

func FuzzTextRoundTrip(f *testing.F) {
	for _, s := range append([]string{"@a #1 GH-2 http://x www.y deadbeefcafe", "&amp; \\< a\u2060b"}, hostile...) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := Text(in, GFM).String()
		if got := unescape(visible(out)); got != clean(in) {
			t.Errorf("round trip of %q: %q, want %q", in, got, clean(in))
		}
		low := strings.ToLower(out)
		for _, bad := range []string{"://", "www.", "<", ">", "\n"} {
			if bad == "www." && strings.Contains(low, `www\.`) {
				t.Errorf("Text(%q) = %q keeps %q", in, out, bad)
			}
			if bad != "www." && strings.Contains(out, bad) {
				t.Errorf("Text(%q) = %q keeps %q", in, out, bad)
			}
		}
	})
}
