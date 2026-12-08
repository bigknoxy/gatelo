package sarif

import (
	"strconv"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// c2Doc is one run with the given driver rules, extra run members and results.
func c2Doc(rules, extra, results string) string {
	if extra != "" {
		extra += ","
	}
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` + rules + `]}},` + extra + `"results":[` + results + `]}]}`
}

// c2Skip parses doc and requires exactly one skipped result and no finding.
func c2Skip(t *testing.T, doc string, failure bool, reason string) {
	t.Helper()
	r := parseStr(t, doc, Options{})
	if len(r.Findings) != 0 || len(r.Skipped) != 1 || r.Skipped[0].Failure != failure || !strings.Contains(r.Skipped[0].Reason, reason) {
		t.Errorf("%s:\nfindings %+v\nskipped %+v\nwant one skip, failure=%v, reason %q", clip(doc), r.Findings, r.Skipped, failure, reason)
	}
}

func c2Found(t *testing.T, doc string, want model.Severity) {
	t.Helper()
	r := parseStr(t, doc, Options{})
	if len(r.Findings) != 1 || len(r.Skipped) != 0 || r.Findings[0].Severity != want {
		t.Errorf("%s:\nfindings %+v\nskipped %+v\nwant one %s finding", clip(doc), r.Findings, r.Skipped, want)
	}
}

const c2Bad = `"locations":[{}]`

func TestC2ResultKind(t *testing.T) {
	for _, kind := range []string{`"FAIL"`, `"Fail"`, `"Pass"`, `" fail"`, `"fail "`, `"failure"`, `"bogus"`, `""`, `"notapplicable"`, `1`, `{}`, `[]`, `true`} {
		for _, rest := range []string{`"level":"error",` + x3Loc, `"level":"none",` + x3Loc, `"level":"none",` + c2Bad} {
			c2Skip(t, c2Doc("", "", `{"ruleId":"R","kind":`+kind+`,`+rest+`}`), true, "invalid result kind")
		}
	}
	c2Found(t, c2Doc("", "", `{"ruleId":"R","kind":null,"level":"error",`+x3Loc+`}`), model.SeverityMajor)
	c2Found(t, c2Doc("", "", `{"ruleId":"R","kind":"fail","level":"none",`+x3Loc+`}`), model.SeverityInfo)
	c2Skip(t, c2Doc("", "", `{"ruleId":"R","kind":"fail","level":"none",`+c2Bad+`}`), true, "location")

	const scored = `{"id":"R","properties":{"security-severity":"9.8"}}`
	for _, kind := range []string{"pass", "open", "informational", "notApplicable", "review"} {
		head := `{"ruleId":"R","kind":"` + kind + `",`
		for _, loc := range []string{x3Loc, c2Bad} {
			// Level none, or no level anywhere: not a failure whatever the score.
			for _, doc := range []string{
				c2Doc(scored, "", head+`"level":"none",`+loc+`}`),
				c2Doc(scored, "", head+loc+`}`),
				c2Doc(`{"id":"R","defaultConfiguration":{"level":"none"}}`, "", head+`"properties":{"security-severity":"10"},`+loc+`}`),
				c2Doc(`{"id":"R","defaultConfiguration":{"level":"error"}}`, "", head+`"level":"none",`+loc+`}`),
			} {
				c2Skip(t, doc, false, "is not a failure")
			}
			// Any other level, explicit or from the rule, is invalid.
			for _, level := range []string{"note", "warning", "error"} {
				c2Skip(t, c2Doc("", "", head+`"level":"`+level+`",`+loc+`}`), true, "is invalid")
				c2Skip(t, c2Doc(`{"id":"R","defaultConfiguration":{"level":"`+level+`"}}`, "", head+loc+`}`), true, "is invalid")
			}
		}
	}
}

// An omitted level takes the rule default, else "warning".
func TestC2OmittedLevelIsFailure(t *testing.T) {
	for _, rules := range []string{
		"",
		`{"id":"R"}`,
		`{"id":"R","defaultConfiguration":{"level":"note"}}`,
		`{"id":"R","defaultConfiguration":{"level":"warning"}}`,
		`{"id":"R","defaultConfiguration":{"level":"error"}}`,
	} {
		c2Skip(t, c2Doc(rules, "", `{"ruleId":"R",`+c2Bad+`}`), true, "location")
	}
	for _, level := range []string{"note", "warning", "error"} {
		c2Skip(t, c2Doc("", "", `{"ruleId":"R","level":"`+level+`",`+c2Bad+`}`), true, "location")
	}
	c2Skip(t, c2Doc(`{"id":"R","defaultConfiguration":{"level":"none"}}`, "", `{"ruleId":"R",`+c2Bad+`}`), false, "location")
}

func TestC2NoLocationIsFailure(t *testing.T) {
	c2Skip(t, c2Doc("", "", `{"ruleId":"R","level":"error"}`), true, "no location")
	c2Skip(t, c2Doc("", "", `{"ruleId":"R","level":"error","locations":[]}`), true, "no location")
	c2Skip(t, c2Doc("", "", `{"ruleId":"R","level":"none"}`), false, "no location")
}

func TestC2RelatedArtifactDisagrees(t *testing.T) {
	doc := c2Doc("", `"artifacts":[{"location":{"uri":"other.go"}}]`,
		`{"ruleId":"R",`+x3Loc+`,"relatedLocations":[{"physicalLocation":{"artifactLocation":{"index":0,"uri":"a.go"}}}]}`)
	wantErr(t, doc, Options{}, "result 0", "artifact index and URI disagree")
}

// c2ArtDoc has one artifact and one result whose location is inline.
func c2ArtDoc(artifact, inline string) string {
	return c2Doc("", `"originalUriBaseIds":{"A":{"uri":"first/"},"B":{"uri":"second/"},"Alias":{"uri":"first/./"}},"artifacts":[{"location":`+artifact+`}]`,
		`{"ruleId":"R","level":"error","locations":[{"physicalLocation":{"artifactLocation":`+inline+`}}]}`)
}

func TestC2ArtifactBaseMatrix(t *testing.T) {
	ids := []string{"", "A", "B", "SRCROOT", "NOPE"}
	accepted := map[[2]string]string{ // {inline, artifact}: finding path, "" if skipped
		{"", ""}: "a.go", {"A", "A"}: "first/a.go", {"B", "B"}: "second/a.go",
		{"SRCROOT", "SRCROOT"}: "a.go", {"", "SRCROOT"}: "a.go", {"SRCROOT", ""}: "a.go",
		{"NOPE", "NOPE"}: "",
	}
	al := func(id, extra string) string {
		if id != "" {
			extra += `,"uriBaseId":` + strconv.Quote(id)
		}
		return `{"uri":"a.go"` + extra + `}`
	}
	for _, inline := range ids {
		for _, art := range ids {
			doc := c2ArtDoc(al(art, ""), al(inline, `,"index":0`))
			path, ok := accepted[[2]string{inline, art}]
			switch {
			case !ok:
				wantErr(t, doc, Options{}, "artifact index and URI disagree")
			case path == "":
				c2Skip(t, doc, true, "no originalUriBaseIds entry")
			default:
				r := parseStr(t, doc, Options{})
				if len(r.Findings) != 1 || r.Findings[0].Location.Path != path {
					t.Errorf("inline %q artifact %q: %+v %+v", inline, art, r.Findings, r.Skipped)
				}
			}
		}
	}
}

func TestC2IdenticalUnresolvableArtifact(t *testing.T) {
	for _, al := range []string{
		`"uri":"https://example.com/a.go"`, `"uri":"../outside.go"`, `"uri":"file://host/a.go"`,
		`"uri":"a.go","uriBaseId":"NOPE"`, `"uri":""`,
	} {
		artifact, inline := `{`+al+`}`, `{"index":0,`+al+`}`
		// As the primary location it is judged like any unusable location.
		c2Skip(t, c2ArtDoc(artifact, inline), true, "location:")
		// As a related location it is dropped and counted.
		doc := c2Doc("", `"artifacts":[{"location":`+artifact+`}]`,
			`{"ruleId":"R",`+x3Loc+`,"relatedLocations":[{"physicalLocation":{"artifactLocation":`+inline+`}}]}`)
		r := parseStr(t, doc, Options{})
		if len(r.Findings) != 1 || r.DroppedSecondaryLocations != 1 {
			t.Errorf("%s: %+v dropped %d", al, r.Findings, r.DroppedSecondaryLocations)
		}
	}
}

// Different references that cannot be made repo-relative stay distinct.
func TestC2UnrelatableArtifactsDisagree(t *testing.T) {
	for _, pair := range [][2]string{
		{"../x.go", "../y.go"},
		{"file:///outside/x.go", "file:///outside/y.go"},
		{"file:////host/a.go", "file:///host/a.go"},
		{"file://host/a.go", "file:///host/a.go"},
		{"file://host/a.go", "file://other/a.go"},
	} {
		for _, p := range [][2]string{pair, {pair[1], pair[0]}} {
			doc := c2ArtDoc(`{"uri":"`+p[0]+`"}`, `{"index":0,"uri":"`+p[1]+`"}`)
			wantErr(t, doc, Options{Root: "/repo"}, "artifact index and URI disagree")
		}
	}
}

func TestC2IndexAndBaseWithoutURI(t *testing.T) {
	for _, art := range []string{`{"uri":"a.go","uriBaseId":"A"}`, `{"uri":"a.go"}`, `{"uriBaseId":"A"}`, `{}`} {
		wantErr(t, c2ArtDoc(art, `{"index":0,"uriBaseId":"B"}`), Options{}, "artifact index and URI disagree")
	}
	wantErr(t, c2ArtDoc(`{"uri":"a.go"}`, `{"index":0,"uriBaseId":"NOPE"}`), Options{}, "artifact index and URI disagree")
	for _, base := range []string{`"A"`, `"Alias"`} {
		r := parseStr(t, c2ArtDoc(`{"uri":"a.go","uriBaseId":"A"}`, `{"index":0,"uriBaseId":`+base+`}`), Options{})
		if len(r.Findings) != 1 || r.Findings[0].Location.Path != "first/a.go" {
			t.Errorf("base %s: %+v %+v", base, r.Findings, r.Skipped)
		}
	}
	c2Found(t, c2ArtDoc(`{"uri":"a.go","uriBaseId":"A"}`, `{"index":0}`), model.SeverityMajor)
}

func TestC2RuleGUID(t *testing.T) {
	const rules = `{"id":"A","guid":"GA"},{"id":"S","guid":"GS","properties":{"security-severity":"9.8"}},{"id":"D1","guid":"GD"},{"id":"D2","guid":"GD"}`
	res := func(ref string) string { return c2Doc(rules, "", `{`+ref+`,"level":"none",`+x3Loc+`}`) }
	for _, ref := range []string{`"rule":{"guid":"GS"}`, `"rule":{"guid":"GS","id":"S"}`, `"rule":{"guid":"GS","index":1}`, `"ruleId":"S/sub","rule":{"guid":"GS"}`} {
		c2Found(t, res(ref), model.SeverityBlocker)
	}
	r := parseStr(t, res(`"rule":{"guid":"GS"}`), Options{})
	if len(r.Findings) == 1 && r.Findings[0].EngineRuleID != "S" {
		t.Errorf("rule id %q, want S", r.Findings[0].EngineRuleID)
	}
	c2Skip(t, c2Doc(rules, "", `{"rule":{"guid":"GS"},"level":"none",`+c2Bad+`}`), true, "location")
	for ref, want := range map[string]string{
		`"ruleId":"X","rule":{"guid":"GS"}`:  "not rule",
		`"ruleId":"A","rule":{"guid":"GS"}`:  "not rule",
		`"ruleIndex":0,"rule":{"guid":"GS"}`: "rule guid names rule 1",
		`"rule":{"guid":"NOPE"}`:             "matches no rule",
		`"rule":{"guid":"GD"}`:               "matches 2 rules",
		`"rule":{"guid":""}`:                 "rule guid is empty",
	} {
		wantErr(t, res(ref), Options{}, want)
	}
	// The guid is looked up in the component the reference names.
	ext := `{"name":"E","rules":[{"id":"S","guid":"GE","properties":{"security-severity":"9.8"}}]}`
	c2Found(t, x3Doc("", ext, `{"rule":{"guid":"GE","toolComponent":{"index":0}},"level":"none",`+x3Loc+`}`), model.SeverityBlocker)
}

func TestC2DeepRuleID(t *testing.T) {
	const deep = `"ruleId":"R/1/2/3/4/5/6/7/8/9"`
	const rules = `{"id":"R","properties":{"security-severity":"9.8"}}`
	for _, loc := range []string{x3Loc, c2Bad} {
		c2Skip(t, c2Doc(rules, "", `{`+deep+`,"level":"none",`+loc+`}`), true, "nested too deeply")
		c2Skip(t, c2Doc(rules, "", `{`+deep+`,"kind":"fail",`+loc+`}`), true, "nested too deeply")
		c2Skip(t, c2Doc(rules, "", `{`+deep+`,"kind":"pass",`+loc+`}`), true, "nested too deeply")
		c2Skip(t, c2Doc(rules, "", `{`+deep+`,"kind":"pass","level":"none",`+loc+`}`), false, "is not a failure")
	}
	// Nothing can be lost without rules, or when a rule is found in time.
	c2Found(t, c2Doc("", "", `{`+deep+`,`+x3Loc+`}`), model.SeverityMinor)
	c2Found(t, c2Doc(`{"id":"R/1"}`, "", `{`+deep+`,`+x3Loc+`}`), model.SeverityMinor)
}

func TestC2RuleConfigurationOverrides(t *testing.T) {
	const off = `{"id":"R","defaultConfiguration":{"level":"none"}}`
	inv := func(overrides string) string {
		return `"invocations":[{"executionSuccessful":true},{"ruleConfigurationOverrides":[` + overrides + `]}]`
	}
	over := func(descriptor, level string) string {
		return `{"descriptor":` + descriptor + `,"configuration":{"level":"` + level + `"}}`
	}
	for _, d := range []string{`{"id":"R"}`, `{"index":0}`, `{"id":"R","index":0}`} {
		c2Skip(t, c2Doc(off, inv(over(d, "error")), `{"ruleId":"R",`+c2Bad+`}`), true, "location")
		c2Found(t, c2Doc(off, inv(over(d, "error")), `{"ruleId":"R",`+x3Loc+`}`), model.SeverityMajor)
	}
	c2Skip(t, c2Doc(`{"id":"R","guid":"G","defaultConfiguration":{"level":"none"}}`, inv(over(`{"guid":"G"}`, "error")), `{"ruleId":"R",`+c2Bad+`}`), true, "location")
	c2Skip(t, c2Doc(off, inv(over(`{"id":"R"}`, "note")), `{"ruleId":"R",`+c2Bad+`}`), true, "location")
	c2Skip(t, c2Doc(off, inv(over(`{"id":"R"}`, "note")), `{"ruleId":"R","kind":"pass",`+c2Bad+`}`), true, "is invalid")
	c2Skip(t, c2Doc("", inv(over(`{"id":"R"}`, "warning")), `{"ruleId":"R","kind":"pass",`+x3Loc+`}`), true, "is invalid")
	c2Found(t, c2Doc("", inv(over(`{"id":"R"}`, "error")), `{"ruleId":"R",`+x3Loc+`}`), model.SeverityMajor)
	// A descriptor for a child id applies to that id only.
	c2Skip(t, c2Doc(off, inv(over(`{"id":"R/sub"}`, "error")), `{"ruleId":"R/sub",`+c2Bad+`}`), true, "location")
	c2Skip(t, c2Doc(off, inv(over(`{"id":"R/sub"}`, "error")), `{"ruleId":"R",`+c2Bad+`}`), false, "location")
	// Overrides never lower, never beat a result level, and only touch their rule.
	c2Found(t, c2Doc(`{"id":"R","defaultConfiguration":{"level":"error"}}`, inv(over(`{"id":"R"}`, "note")), `{"ruleId":"R",`+x3Loc+`}`), model.SeverityMajor)
	c2Found(t, c2Doc("", inv(over(`{"id":"R"}`, "note")), `{"ruleId":"R",`+x3Loc+`}`), model.SeverityMinor)
	c2Found(t, c2Doc(off, inv(over(`{"id":"R"}`, "none")), `{"ruleId":"R",`+x3Loc+`}`), model.SeverityInfo)
	c2Skip(t, c2Doc(off, inv(over(`{"id":"R"}`, "error")), `{"ruleId":"R","level":"none",`+c2Bad+`}`), false, "location")
	c2Skip(t, c2Doc(off+`,{"id":"Q","defaultConfiguration":{"level":"none"}}`, inv(over(`{"id":"Q"}`, "error")), `{"ruleId":"R",`+c2Bad+`}`), false, "location")
	// The highest of several wins.
	c2Found(t, c2Doc(off, inv(over(`{"id":"R"}`, "error")+","+over(`{"id":"R"}`, "note")), `{"ruleId":"R",`+x3Loc+`}`), model.SeverityMajor)

	for override, want := range map[string]string{
		over(`{"id":"R"}`, "Error"):                 "invalid level",
		`{"configuration":{"level":"error"}}`:       "no descriptor",
		over(`{}`, "error"):                         "names no rule",
		over(`{"index":7}`, "error"):                "out of range",
		over(`{"guid":"NOPE"}`, "error"):            "matches no rule",
		`{"descriptor":{"id":"R"},"Descriptor":{}}`: "repeated key",
		`1`: "rule configuration override 0",
	} {
		wantErr(t, c2Doc(off, inv(override), ""), Options{}, want)
	}
	wantErr(t, c2Doc(off, `"invocations":[{"ruleConfigurationOverrides":[],"ruleConfigurationOverrides":[]}]`, ""), Options{}, "repeated key")
	wantErr(t, c2Doc(off, `"invocations":[{"ruleConfigurationOverrides":{}}]`, ""), Options{}, "expected an array")
	many := strings.Repeat(`{},`, maxRuleOverrides) + `{}`
	wantErr(t, c2Doc(off, inv(many), ""), Options{}, "more than 10000 rule configuration overrides")
	// A value that cannot hold an override is still ignored.
	for _, v := range []string{`1`, `{}`, `[1]`, `null`} {
		parseStr(t, c2Doc(off, `"invocations":`+v, ""), Options{})
	}
}

func TestC2ExternalResults(t *testing.T) {
	for extra, want := range map[string]bool{
		`"externalPropertyFileReferences":{"results":[{"location":{"uri":"r.json"}}]}`: true,
		`"externalPropertyFileReferences":{"results":[]}`:                              false,
		`"externalPropertyFileReferences":{"artifacts":[{}]}`:                          false,
		`"externalPropertyFileReferences":null`:                                        false,
	} {
		if got := parseStr(t, c2Doc("", extra, ""), Options{}).ExternalResults; got != want {
			t.Errorf("%s: ExternalResults = %v", extra, got)
		}
	}
}
