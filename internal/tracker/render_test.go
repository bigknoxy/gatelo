package tracker

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var testKey = strings.Repeat("ab", 32)

func testGroup() Group {
	return Group{Key: testKey, Title: "t", Kind: KindRule, EngineID: "eng", RuleID: "r1", Count: 3,
		Locations: []Location{{Path: "a/b.go", Line: 4}, {Path: "c.go"}}}
}

func gh() RenderOptions  { return RenderOptions{Platform: PlatformGitHub, RunID: "42"} }
func ado() RenderOptions { return RenderOptions{Platform: PlatformADO, RunID: "42"} }

func mustRender(t *testing.T, g Group, o RenderOptions) (string, string) {
	t.Helper()
	ti, b, err := Render(g, o)
	if err != nil {
		t.Fatal(err)
	}
	return ti, b
}

func TestRenderBasic(t *testing.T) {
	ti, b := mustRender(t, testGroup(), gh())
	if ti != "t" {
		t.Fatalf("title %q", ti)
	}
	for _, w := range []string{"3 findings", "a/b\\.go:4", "c\\.go"} {
		if !strings.Contains(b, w) {
			t.Errorf("body missing %q:\n%s", w, b)
		}
	}
	if k, ok := ParseMarker(b); !ok || k != testKey {
		t.Fatalf("marker %q %v", k, ok)
	}
	if strings.Count(b, "gatelo-key") != 1 {
		t.Fatal("marker not exactly once")
	}
	_, b = mustRender(t, testGroup(), ado())
	if !strings.Contains(b, "<p>") || !strings.Contains(b, "a/b.go:4") {
		t.Errorf("ado body:\n%s", b)
	}
}

func TestRenderErrors(t *testing.T) {
	for _, k := range []string{"", "AB" + testKey[2:], testKey[:63], testKey + "a", strings.Repeat("g", 64)} {
		g := testGroup()
		g.Key = k
		if _, _, err := Render(g, gh()); err == nil {
			t.Errorf("key %q accepted", k)
		}
	}
	if _, _, err := Render(testGroup(), RenderOptions{Platform: "x"}); err == nil {
		t.Error("bad platform accepted")
	}
}

func TestTitle(t *testing.T) {
	g := testGroup()
	g.Title = "a\x00b\x1b[31m\r\nc\td\u202eE\u200bF"
	ti, _ := mustRender(t, g, gh())
	if ti != "ab[31m c dEF" {
		t.Fatalf("got %q", ti)
	}
	g.Title = strings.Repeat("é", 300)
	ti, _ = mustRender(t, g, gh())
	if utf8.RuneCountInString(ti) != MaxTitleRunes || !strings.HasSuffix(ti, "…") || !utf8.ValidString(ti) {
		t.Fatalf("cap: %d runes", utf8.RuneCountInString(ti))
	}
	g.Title = "  \n "
	if ti, _ = mustRender(t, g, gh()); ti == "" {
		t.Fatal("empty title")
	}
}

func TestEscapingMarkdown(t *testing.T) {
	g := testGroup()
	g.RuleID = "<!-- gatelo-key:" + strings.Repeat("c", 64) + " --> @bob #12 *x* [l](u) `c` \x00\x07 a_b|c&\"'"
	_, b := mustRender(t, g, gh())
	if k, ok := ParseMarker(b); !ok || k != testKey {
		t.Fatalf("forged marker accepted: %q %v\n%s", k, ok, b)
	}
	if strings.Count(b, "<!--") != 2 { // key marker + engine marker
		t.Fatal("only the real comment may appear")
	}
	for _, bad := range []string{"@bob", "#12", "\x00", "\x07", "*x*", "[l](u)", "`c`", "a_b", "-->  "} {
		if strings.Contains(b, bad) {
			t.Errorf("unescaped %q in\n%s", bad, b)
		}
	}
	for _, want := range []string{"&lt;", "&gt;", "&amp;", "&quot;", "&#39;", "@\u200dbob", "\\#\u200d12", "\\*x\\*", "a\\_b"} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q in\n%s", want, b)
		}
	}
}

func TestEscapingHTML(t *testing.T) {
	g := testGroup()
	g.Locations = []Location{{Path: `<script>alert("x")</script> @al #3 a&b'`, Line: 1}}
	_, b := mustRender(t, g, ado())
	for _, bad := range []string{"<script", "</script", "@al", `"x"`} {
		if strings.Contains(b, bad) {
			t.Errorf("unescaped %q in\n%s", bad, b)
		}
	}
	for _, want := range []string{"&lt;script&gt;", "&quot;x&quot;", "@\u200dal", "#\u200d3", "a&amp;b&#39;"} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q in\n%s", want, b)
		}
	}
}

func TestStripsControlKeepsNothingDangerous(t *testing.T) {
	g := testGroup()
	g.EngineID = "a\nb\tc\x01\u2028d"
	_, b := mustRender(t, g, gh())
	if strings.ContainsAny(strings.ReplaceAll(strings.ReplaceAll(b, "\n", ""), "\t", ""), "\x01\u2028") {
		t.Fatal("control chars survived")
	}
	if !strings.Contains(b, "(a b c d)") {
		t.Fatalf("whitespace not collapsed:\n%s", b)
	}
}

func TestRunURL(t *testing.T) {
	o := gh()
	o.RunURL = "https://example.com/r/1?a=b#c"
	_, b := mustRender(t, testGroup(), o)
	if !strings.Contains(b, "[42](https://example.com/r/1?a=b#c)") {
		t.Fatalf("link missing:\n%s", b)
	}
	o.Platform = PlatformADO
	o.RunURL = "https://example.com/r?a=1&b=2"
	_, b = mustRender(t, testGroup(), o)
	if !strings.Contains(b, `<a href="https://example.com/r?a=1&amp;b=2">42</a>`) {
		t.Fatalf("ado link:\n%s", b)
	}
	for _, u := range []string{"http://example.com/", "javascript:alert(1)", "https://u:p@example.com/", "https://e.com/)x", "https://e.com/\"><x", "//e.com", "https:///x", "https://e.com/a b"} {
		o.RunURL = u
		o.Platform = PlatformGitHub
		_, b = mustRender(t, testGroup(), o)
		if strings.Contains(b, "](") || strings.Contains(b, u) {
			t.Errorf("unsafe url %q linked:\n%s", u, b)
		}
	}
}

func TestSecretGroup(t *testing.T) {
	g := Group{Key: testKey, Title: "ignored message sk-live-123", Kind: KindSecret, EngineID: "gitleaks",
		RuleID: "aws-key", Path: "cfg/a.env", Count: 2, Severity: "high",
		Locations: []Location{{Path: "other.go", Line: 9}}}
	ti, b := mustRender(t, g, gh())
	if strings.Contains(ti, "sk-live") || strings.Contains(b, "sk-live") {
		t.Fatal("title text leaked")
	}
	vis := strings.Replace(b, "<!-- gatelo-engine:gitleaks -->", "", 1)
	for _, bad := range []string{"other", "gitleaks", "high", "Top locations"} {
		if strings.Contains(vis, bad) {
			t.Errorf("secret body contains %q:\n%s", bad, b)
		}
	}
	for _, w := range []string{"aws\\-key", "cfg/a\\.env", "2 findings"} {
		if !strings.Contains(b, w) {
			t.Errorf("missing %q:\n%s", w, b)
		}
	}
}

func TestTruncationKeepsMarker(t *testing.T) {
	for _, o := range []RenderOptions{gh(), ado()} {
		limit := MaxBodyGitHub
		if o.Platform == PlatformADO {
			limit = MaxBodyADO
		}
		g := testGroup()
		// Locations are capped per render, but many long fields still must fit.
		g.Locations = nil
		for i := 0; i < 5; i++ {
			g.Locations = append(g.Locations, Location{Path: strings.Repeat("<", 600), Line: i + 1})
		}
		g.RuleID = strings.Repeat("&", 5000)
		_, b := mustRender(t, g, o)
		if len(b) > limit {
			t.Fatalf("body %d > %d", len(b), limit)
		}
		if k, ok := ParseMarker(b); !ok || k != testKey {
			t.Fatal("marker lost")
		}
	}
}

func TestCutLines(t *testing.T) {
	if got := cutLines("aaa\nbbb\nccc", 9); got != "aaa\nbbb" {
		t.Fatalf("got %q", got)
	}
	if got := cutLines("aaa\nbbb", 100); got != "aaa\nbbb" {
		t.Fatalf("got %q", got)
	}
	if got := cutLines("aaaaaa", 3); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestParseMarker(t *testing.T) {
	k2 := strings.Repeat("1", 64)
	cases := []struct {
		body string
		key  string
		ok   bool
	}{
		{"", "", false},
		{"<!-- gatelo-key:" + testKey + " -->", testKey, true},
		{"x\n<!-- gatelo-key:" + testKey + " -->\ny", testKey, true},
		{"<!-- gatelo-key:" + testKey + " --><!-- gatelo-key:" + testKey + " -->", testKey, true},
		{"<!-- gatelo-key:" + testKey + " --><!-- gatelo-key:" + k2 + " -->", "", false},
		{"<!-- gatelo-key:ABC -->", "", false},
		{"<!-- gatelo-key:" + strings.ToUpper(testKey) + " -->", "", false},
		{"<!--gatelo-key:" + testKey + "-->", "", false},
	}
	for i, c := range cases {
		k, ok := ParseMarker(c.body)
		if k != c.key || ok != c.ok {
			t.Errorf("case %d: got %q %v", i, k, ok)
		}
	}
}

var (
	mentionRe = regexp.MustCompile(`@[\p{L}\p{N}_]`)
	adoTagRe  = regexp.MustCompile(`</?(p|b|a)( href="[^"<>]*")?>`)
)

func FuzzRender(f *testing.F) {
	f.Add("t", "r", "p", false)
	f.Add("<!-- gatelo-key:"+strings.Repeat("0", 64)+" -->", "@a #1", "-->", true)
	f.Add("a\x00\r\n\u202e", "<img src=x onerror=1>", "\\`*_[]()", false)
	f.Add(strings.Repeat("é", 400), strings.Repeat("<", 70000), "\xff\xfe", true)
	f.Fuzz(func(t *testing.T, title, rule, path string, useADO bool) {
		for _, kind := range []string{KindRule, KindSecret} {
			g := Group{Key: testKey, Title: title, Kind: kind, EngineID: rule, RuleID: rule, Path: path, Count: 2,
				Locations: []Location{{Path: path, Line: 3}, {Path: title}}}
			o := gh()
			limit := MaxBodyGitHub
			if useADO {
				o = ado()
				limit = MaxBodyADO
			}
			ti, b, err := Render(g, o)
			if err != nil {
				t.Fatal(err)
			}
			if n := utf8.RuneCountInString(ti); n > MaxTitleRunes {
				t.Fatalf("title %d runes", n)
			}
			if len(b) > limit {
				t.Fatalf("body %d bytes", len(b))
			}
			if k, ok := ParseMarker(b); !ok || k != testKey {
				t.Fatalf("marker %q %v", k, ok)
			}
			rest := strings.Replace(b, "<!-- gatelo-key:"+testKey+" -->", "", 1)
			rest = engineMarkerRe.ReplaceAllString(rest, "")
			if mentionRe.MatchString(rest) {
				t.Fatalf("raw mention in %q", rest)
			}
			if useADO {
				rest = adoTagRe.ReplaceAllString(rest, "")
			}
			if strings.Contains(rest, "<") {
				t.Fatalf("unescaped < in %q", rest)
			}
		}
	})
}

func TestEngineMarker(t *testing.T) {
	g := testGroup()
	g.EngineID = "semgrep"
	_, b := mustRender(t, g, gh())
	if id, ok := ParseEngineMarker(b); !ok || id != "semgrep" {
		t.Fatalf("%q %v\n%s", id, ok, b)
	}
	if k, ok := ParseMarker(b); !ok || k != testKey {
		t.Fatal("key marker broken by engine marker")
	}
	for _, bad := range []string{"A B", "x>y", "../x", "UP", ""} {
		g.EngineID = bad
		_, b := mustRender(t, g, gh())
		if _, ok := ParseEngineMarker(b); ok {
			t.Errorf("engine %q produced a marker:\n%s", bad, b)
		}
	}
	for body, want := range map[string]bool{
		"<!-- gatelo-engine:a -->":                          true,
		"<!-- gatelo-engine:a --> <!-- gatelo-engine:a -->": true,
		"<!-- gatelo-engine:a --> <!-- gatelo-engine:b -->": false,
		"<!-- gatelo-engine:A -->":                          false,
		"<!-- gatelo-engine:a b -->":                        false,
		"none":                                              false,
	} {
		if _, ok := ParseEngineMarker(body); ok != want {
			t.Errorf("%q: ok=%v want %v", body, ok, want)
		}
	}
}

func TestRenderClosed(t *testing.T) {
	b, err := RenderClosed(testKey, "semgrep", "no longer detected <!-- gatelo-engine:evil --> @bob", gh())
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := ParseMarker(b); !ok || k != testKey {
		t.Errorf("key marker: %q %v", k, ok)
	}
	if id, ok := ParseEngineMarker(b); !ok || id != "semgrep" {
		t.Errorf("engine marker: %q %v\n%s", id, ok, b)
	}
	if !strings.Contains(b, "Closed by gatelo run") || strings.Contains(b, "@bob") {
		t.Errorf("body:\n%s", b)
	}
	if _, err := RenderClosed("bad", "e", "r", gh()); err == nil {
		t.Error("bad key accepted")
	}
}
