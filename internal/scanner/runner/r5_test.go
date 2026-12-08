package runner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// suppressedSARIF has one result per suppression, all on f.txt.
func suppressedSARIF(t *testing.T, suppressions ...map[string]string) string {
	t.Helper()
	var results []any
	for _, s := range suppressions {
		r := map[string]any{
			"ruleId":    "R",
			"message":   map[string]string{"text": "m"},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": "f.txt"}, "region": map[string]int{"startLine": 1}}}},
		}
		if s != nil {
			r["suppressions"] = []any{s}
		}
		results = append(results, r)
	}
	b, err := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]string{"name": "x"}}, "results": results}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func runSuppressed(t *testing.T, a Adapter, doc string) Result {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The document is copied from a file, so it needs no shell quoting.
	src := filepath.Join(t.TempDir(), "doc.sarif")
	if err := os.WriteFile(src, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r := Run(context.Background(), a, script(t, "cat '"+src+"' > \"$1\""), root, Options{})
	if r.Status != StatusOK {
		t.Fatalf("%+v", r)
	}
	return r
}

func TestEngineRunIgnoresSuppressions(t *testing.T) {
	r := runSuppressed(t, fake{}, suppressedSARIF(t,
		map[string]string{"kind": "inSource", "justification": "nosec"},
		map[string]string{"kind": "external"},
		nil,
	))
	if len(r.Findings) != 3 {
		t.Fatalf("%+v", r.Findings)
	}
	var messages []string
	for _, f := range r.Findings {
		if f.Suppressed != nil {
			t.Errorf("still suppressed: %+v", f.Suppressed)
		}
		messages = append(messages, f.Message)
	}
	slices.Sort(messages)
	want := []string{"m", "m [suppression ignored: engine]", "m [suppression ignored: inline: nosec]"}
	if !slices.Equal(messages, want) {
		t.Errorf("messages %q want %q", messages, want)
	}
	wantWarnings := []string{"fake: 2 suppressions in the analysed tree were ignored"}
	if !slices.Equal(r.Warnings, wantWarnings) {
		t.Errorf("warnings %q want %q", r.Warnings, wantWarnings)
	}
}

func TestEngineRunWithoutSuppressionsHasNoWarning(t *testing.T) {
	r := runSuppressed(t, fake{}, suppressedSARIF(t, nil))
	if len(r.Warnings) != 0 || r.Findings[0].Message != "m" {
		t.Fatalf("%+v", r)
	}
}

type suppressionSpy struct {
	fake
	sawSuppressed *bool
}

func (s suppressionSpy) Validate(v Validation) ([]string, error) {
	for _, f := range v.Findings {
		if f.Suppressed != nil {
			*s.sawSuppressed = true
		}
	}
	return nil, nil
}

// Validate must see what the engine reported, so clearing comes after it.
func TestValidatorRunsBeforeSuppressionsAreCleared(t *testing.T) {
	saw := false
	r := runSuppressed(t, suppressionSpy{sawSuppressed: &saw}, suppressedSARIF(t, map[string]string{"kind": "inSource"}))
	if !saw {
		t.Error("Validate saw no suppression")
	}
	if r.Findings[0].Suppressed != nil {
		t.Errorf("still suppressed: %+v", r.Findings[0].Suppressed)
	}
}

func TestIgnoredSuppressionReasonIsSanitized(t *testing.T) {
	r := runSuppressed(t, fake{}, suppressedSARIF(t, map[string]string{"kind": "inSource", "justification": "a\u202eb\x1bc\nd"}))
	got := r.Findings[0].Message
	if strings.ContainsAny(got, "\u202e\x1b\n") || got != "m [suppression ignored: inline: ab?cd]" {
		t.Errorf("message %q", got)
	}
}

func TestIgnoredSuppressionNoteIsBounded(t *testing.T) {
	// Offsets of 0 to 3 bytes put the cut at every position inside a rune.
	for _, prefix := range []string{"", "a", "aa", "aaa"} {
		for _, unit := range []string{"x", "é", "€", "𐍈"} {
			r := runSuppressed(t, fake{}, suppressedSARIF(t, map[string]string{"kind": "inSource", "justification": prefix + strings.Repeat(unit, 2000)}))
			got := r.Findings[0].Message
			grown := len(got) - len("m")
			if grown > 300 || grown < 190 || !utf8.ValidString(got) || strings.ContainsRune(got, utf8.RuneError) ||
				!strings.HasPrefix(got, "m [suppression ignored: inline: ") || !strings.HasSuffix(got, "]") {
				t.Errorf("prefix %q unit %q: grew %d: %q", prefix, unit, grown, got)
			}
		}
	}
}
