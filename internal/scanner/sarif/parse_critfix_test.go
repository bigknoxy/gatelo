package sarif

import (
	"fmt"
	"strings"
	"testing"
)

func TestCritFixBaseChain(t *testing.T) {
	var bases []string
	for i := 0; i <= 32; i++ {
		next := fmt.Sprintf("B%d", i+1)
		if i == 32 {
			next = "SRCROOT"
		}
		bases = append(bases, fmt.Sprintf(`"B%d":{"uriBaseId":%q}`, i, next))
	}
	at := func(base string) string {
		return `{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go","uriBaseId":"` + base + `"}}}]}`
	}
	doc := func(results string) string {
		return runDoc(`"originalUriBaseIds":{` + strings.Join(bases, ",") + `},"results":[` + results + `]`)
	}
	if got := parseStr(t, doc(at("B1")), Options{}); len(got.Findings) != 1 {
		t.Fatalf("32 links: %+v", got)
	}
	wantErr(t, doc(at("B0")), Options{}, "uriBaseId chain is longer than 32")
	wantErr(t, doc(at("B1")+","+at("B0")), Options{}, "uriBaseId chain is longer than 32")
}

func TestCritFixSuppression(t *testing.T) {
	for _, entry := range []string{`null`, `{}`, `{"kind":""}`, `{"kind":"bogus"}`, `{"status":"rejected"}`, `{"kind":"external","status":""}`, `{"kind":"external","status":"bogus"}`, `{"kind":"external","status":null}`} {
		t.Run(entry, func(t *testing.T) {
			doc := one(`{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}],"suppressions":[`+entry+`]}`, "")
			wantErr(t, doc, Options{}, "suppression 0: invalid")
		})
	}
}

func TestCritFixMessageBudget(t *testing.T) {
	result := `{"ruleId":"R","message":{"id":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}`
	run := `{"tool":{"driver":{"name":"T","rules":[{"id":"R","messageStrings":{"m":{"text":"` + strings.Repeat("x", 1024) + `"}}}]}},"results":[` + strings.Repeat(result+",", 3) + result + `]}`
	doc := `{"version":"2.1.0","runs":[` + run + "," + run + `]}`
	wantErr(t, doc, Options{MaxBytes: 4096}, "rendered messages exceed 4096 bytes")
	got := parseStr(t, doc, Options{MaxBytes: 8192})
	if len(got.Findings) != 8 {
		t.Fatalf("at budget: got %d findings", len(got.Findings))
	}
}

func TestCritFixRunShape(t *testing.T) {
	for _, opt := range []Options{{}, {EngineID: "engine"}, {Invocations: true}, {EngineID: "engine", Invocations: true}} {
		for _, entry := range []string{`null`, `{}`, `{"tool":null}`, `{"tool":{}}`, `{"tool":{"driver":null}}`} {
			wantErr(t, `{"version":"2.1.0","runs":[`+entry+`]}`, opt, "run 0: expected run with a tool.driver object")
		}
	}
	parseStr(t, `{"version":"2.1.0","runs":[{"tool":{"driver":{}}}]}`, Options{EngineID: "engine"})
}

func TestCritFixArtifactIndex(t *testing.T) {
	doc := func(al string) string {
		return one(`{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":`+al+`}}]}`,
			`"artifacts":[{"location":{"uri":"other.go"}},{}]`)
	}
	for _, al := range []string{`{"uri":"direct.go","index":99}`, `{"index":99}`, `{"index":-2}`} {
		wantErr(t, doc(al), Options{}, "artifact index out of range")
	}
	for _, uri := range []string{"different.go", ""} {
		wantErr(t, doc(fmt.Sprintf(`{"uri":%q,"index":0}`, uri)), Options{}, "artifact index and URI disagree")
	}
	got := parseStr(t, doc(`{"uri":"%6Fther.go","index":0}`), Options{})
	if len(got.Findings) != 1 || got.Findings[0].Location.Path != "other.go" {
		t.Fatalf("equivalent URI spelling: %+v", got)
	}
	wantErr(t, runDoc(`"artifacts":[{"location":{"index":1}}]`), Options{}, "artifact 0: artifact index out of range")
	wantErr(t, runDoc(`"originalUriBaseIds":{"B":{"index":0}}`), Options{}, "artifact index out of range")
	if got := parseStr(t, doc(`{"uri":"direct.go","index":1}`), Options{}); len(got.Findings) != 1 || got.Findings[0].Location.Path != "direct.go" {
		t.Fatalf("absent indexed URI: %+v", got)
	}
}

func TestCritFixWhitespace(t *testing.T) {
	res := parseStr(t, one(resAt("file:///repo%20/a.go"), ""), Options{Root: "/repo "})
	if len(res.Findings) != 1 || res.Findings[0].Location.Path != "a.go" {
		t.Errorf("root ending in a space: %+v", res)
	}
	for _, uri := range []string{" a.go", "a.go ", "\u00a0a.go", "a.go\u2003"} {
		for _, raw := range []bool{false, true} {
			res := parseStr(t, one(resAt(uri), ""), Options{RawPaths: raw})
			if len(res.Findings) != 0 || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0].Reason, "whitespace") {
				t.Errorf("%q (raw=%v): %+v", uri, raw, res)
			}
		}
	}
}

func TestCritFixIgnoredNotifications(t *testing.T) {
	opt := Options{Root: "/repo", Invocations: true}
	item := func(level, locations string) string {
		return `{"level":"` + level + `","locations":[` + locations + `]}`
	}
	location := func(al string) string {
		return `{"physicalLocation":{"artifactLocation":` + al + `}}`
	}
	doc := func(items string) string {
		return runDoc(`"results":[` + resAt("a.go") + `],"invocations":[{"toolExecutionNotifications":[` + items + `]}]`)
	}
	path := location(`{"uri":"a.go"}`)
	cases := []struct{ name, level, locations, want string }{
		{"paths", "warning", strings.Repeat(path+",", 50) + path, "more than 50 paths"},
		{"outside", "warning", location(`{"uri":"file:///outside/a.go"}`), "outside the repo root"},
		{"missing base", "warning", location(`{"uri":"a.go","uriBaseId":"MISSING"}`), "has no originalUriBaseIds entry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseStr(t, doc(item(tc.level, tc.locations)), opt)
			if len(got.Notifications) != 0 || len(got.Findings) != 1 {
				t.Fatalf("ignored: %+v", got)
			}
			wantErr(t, doc(item("error", tc.locations)), opt, tc.want)
		})
	}
	t.Run("budget", func(t *testing.T) {
		notes := strings.Repeat(`{"level":"note"},`, 10_000) + `{"level":"note"}`
		for _, level := range []string{"note", "warning"} {
			got := parseStr(t, doc(strings.ReplaceAll(notes, "note", level)), opt)
			if len(got.Notifications) != 0 || len(got.Findings) != 1 {
				t.Fatalf("%s: ignored notifications %d, findings %d", level, len(got.Notifications), len(got.Findings))
			}
		}
		wantErr(t, doc(strings.ReplaceAll(notes, "note", "error")), opt, "more than 10000 notifications")
	})
}

func TestCrit2ArtifactBaseConsistency(t *testing.T) {
	doc := func(base string) string {
		return runDoc(`"originalUriBaseIds":{"A":{"uri":"first/"},"B":{"uri":"second/"},"Alias":{"uri":"first/./"}},"artifacts":[{"location":{"uri":"a.go","uriBaseId":"A"}}],"results":[{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"index":0,"uri":"a.go","uriBaseId":"` + base + `"}}}]}]`)
	}
	wantErr(t, doc("B"), Options{}, "artifact index and URI disagree")
	got := parseStr(t, doc("Alias"), Options{})
	if len(got.Findings) != 1 || got.Findings[0].Location.Path != "first/a.go" {
		t.Fatalf("equivalent bases: %+v", got)
	}
}

func TestIndexedBaseCanIdentifyRoot(t *testing.T) {
	doc := runDoc(`"artifacts":[{"location":{"uri":"file:///repo/"}}],"originalUriBaseIds":{"ROOT":{"index":0,"uri":"file:///repo/"}},"results":[{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go","uriBaseId":"ROOT"}}}]}]`)
	got := parseStr(t, doc, Options{Root: "/repo"})
	if len(got.Findings) != 1 || got.Findings[0].Location.Path != "a.go" {
		t.Fatalf("indexed root base: %+v", got)
	}
}

func TestValidatedRunCount(t *testing.T) {
	const doc = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"A"}}},{"tool":{"driver":{"name":"B"}}}]}`
	if got := parseStr(t, doc, Options{}); got.RunCount != 2 {
		t.Fatalf("run count = %d, want 2", got.RunCount)
	}
}

func TestFailureClassificationWithAndWithoutLocation(t *testing.T) {
	const fields = `"ruleId":"R","kind":"pass","level":"none","properties":{"security-severity":4}`
	res := parseStr(t, runDoc(`"results":[{`+fields+`,`+x3Loc+`},{`+fields+`,"locations":[{}]}]`), Options{})
	if len(res.Findings) != 0 || len(res.Skipped) != 2 || res.Skipped[0].Failure || res.Skipped[1].Failure {
		t.Fatalf("scored pass results: %+v %+v", res.Findings, res.Skipped)
	}
}
