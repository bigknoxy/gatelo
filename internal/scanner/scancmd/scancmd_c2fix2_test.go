package scancmd

import (
	"bytes"
	"strings"
	"testing"
)

// The SARIF review probes, end to end through the command.
func TestC2Fix2Probes(t *testing.T) {
	root, _ := testRepo(t)
	const bad = `"locations":[{}]`
	const good = `"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src.go"},"region":{"startLine":2}}}]`
	wrap := func(run string) string { return `{"version":"2.1.0","runs":[` + run + `]}` }
	doc := func(rules, extra, result string) string {
		return wrap(`{"tool":{"driver":{"name":"T"` + rules + `}}` + extra + `,"results":[` + result + `]}`)
	}
	const scored = `,"rules":[{"id":"R","properties":{"security-severity":"9.8"}}]`
	const off = `,"rules":[{"id":"R","defaultConfiguration":{"level":"none"}}]`
	identical := func(al string) string {
		return doc("", `,"artifacts":[{"location":{`+al+`}}]`,
			`{"ruleId":"R",`+good+`,"relatedLocations":[{"physicalLocation":{"artifactLocation":{"index":0,`+al+`}}}]}`)
	}
	const imported = "minor=1"
	cases := []struct {
		name, doc string
		code      int
		stderr    string // required in stderr
		stdout    string // required in stdout
	}{
		{"P01 kind FAIL", doc("", "", `{"ruleId":"R","kind":"FAIL","level":"error",`+bad+`}`), 2, "invalid result kind", ""},
		// P02 as written (kind pass, level none, score): not a failure by the
		// product decision for this round.
		{"P02 pass none scored", doc("", "", `{"ruleId":"R","kind":"pass","level":"none","properties":{"security-severity":"0.1"},`+bad+`}`), 0, "skipped 1 item(s)", "blocker=0 critical=0 major=0 minor=0 info=0"},
		{"P06 deep id", doc(scored, "", `{"ruleId":"R/1/2/3/4/5/6/7/8/9","level":"none",`+bad+`}`), 2, "nested too deeply", ""},
		{"P08 kind Fail", doc("", "", `{"ruleId":"R","kind":"Fail","level":"error",`+good+`}`), 2, "invalid result kind", ""},
		{"P09 kind bogus", doc("", "", `{"ruleId":"R","kind":"bogus","level":"error",`+bad+`}`), 2, "invalid result kind", ""},
		{"kind space fail", doc("", "", `{"ruleId":"R","kind":" fail","level":"error",`+good+`}`), 2, "invalid result kind", ""},
		{"kind failure", doc("", "", `{"ruleId":"R","kind":"failure","level":"error",`+good+`}`), 2, "invalid result kind", ""},
		{"kind pass level error", doc("", "", `{"ruleId":"R","kind":"pass","level":"error",`+good+`}`), 2, "is invalid", ""},
		{"P14 pass scored rule", doc(scored, "", `{"ruleId":"R","kind":"pass","level":"none",`+good+`}`), 0, "skipped 1 item(s)", "blocker=0 critical=0 major=0 minor=0 info=0"},
		{"P15 notApplicable scored rule", doc(scored, "", `{"ruleId":"R","kind":"notApplicable",`+good+`}`), 0, "skipped 1 item(s)", "blocker=0"},
		{"P16 invocation override", doc(off, `,"invocations":[{"executionSuccessful":true,"ruleConfigurationOverrides":[{"descriptor":{"id":"R"},"configuration":{"level":"error"}}]}]`, `{"ruleId":"R",`+bad+`}`), 2, "skipped 1 failure", ""},
		{"guid scored rule", doc(`,"rules":[{"id":"S","guid":"11111111-1111-1111-1111-111111111111","properties":{"security-severity":"9.8"}}]`, "", `{"rule":{"guid":"11111111-1111-1111-1111-111111111111"},"level":"none",`+good+`}`), 1, "", "blocker=1"},
		{"guid with another ruleId", doc(`,"rules":[{"id":"S","guid":"11111111-1111-1111-1111-111111111111","properties":{"security-severity":"9.8"}}]`, "", `{"ruleId":"X","rule":{"guid":"11111111-1111-1111-1111-111111111111"},"level":"none",`+good+`}`), 2, "not rule", ""},
		{"P17 no runs", `{"version":"2.1.0"}`, 2, "contains no runs", ""},
		{"runs empty", wrap(""), 2, "contains no runs", ""},
		{"runs null", `{"version":"2.1.0","runs":null}`, 2, "contains no runs", ""},
		{"results external", wrap(`{"tool":{"driver":{"name":"T"}},"externalPropertyFileReferences":{"results":[{"location":{"uri":"r.json"}}]}}`), 2, "externalPropertyFileReferences", ""},
		{"index and base without uri", doc("", `,"originalUriBaseIds":{"A":{"uri":"./"},"B":{"uri":"second/"}},"artifacts":[{"location":{"uri":"src.go","uriBaseId":"A"}}]`, `{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"index":0,"uriBaseId":"B"}}}]}`), 2, "artifact index and URI disagree", ""},
		{"identical https", identical(`"uri":"https://example.com/a.go"`), 0, "", imported},
		{"identical outside", identical(`"uri":"../outside.go"`), 0, "", imported},
		{"identical host", identical(`"uri":"file://host/a.go"`), 0, "", imported},
		{"identical undeclared base", identical(`"uri":"a.go","uriBaseId":"NOPE"`), 0, "", imported},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			write(t, root, "p.sarif", tc.doc)
			run := func(extra ...string) (int, string, string) {
				var out, stderr bytes.Buffer
				code := Run(append([]string{"--local", "--root", root, "--sarif", "p.sarif"}, extra...), &out, &stderr)
				return code, out.String(), stderr.String()
			}
			code, out, stderr := run()
			t.Logf("exit=%d stderr=%q out=%q", code, stderr, strings.TrimSpace(out))
			if code != tc.code || !strings.Contains(stderr, tc.stderr) || !strings.Contains(out, tc.stdout) {
				t.Fatalf("exit %d, want %d with stderr %q and stdout %q", code, tc.code, tc.stderr, tc.stdout)
			}
			// Parse errors stay fatal; everything skipped can be allowed.
			if tc.code == 2 && !strings.Contains(tc.stderr, "not rule") && !strings.Contains(tc.stderr, "disagree") {
				if code, _, stderr := run("--allow-skipped-sarif"); code == 2 {
					t.Fatalf("with --allow-skipped-sarif: exit 2, %s", stderr)
				}
			}
		})
	}
}
