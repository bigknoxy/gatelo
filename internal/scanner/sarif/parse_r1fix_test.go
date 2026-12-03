package sarif

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func runDoc(body string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},` + body + `}]}`
}

func uriResult(uri string) string {
	return `{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":` + strconv.Quote(uri) + `}}}]}`
}

func noteAt(artifactLocation string) string {
	return `{"toolExecutionNotifications":[{"level":"error","locations":[{"physicalLocation":{"artifactLocation":` + artifactLocation + `}}]}]}`
}

// One large rule property bag must not be copied for every finding.
func TestOriginRulePropertiesShared(t *testing.T) {
	res := `{"ruleId":"R","message":{"text":"m"},"properties":{"p":1},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}`
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[{"id":"R","properties":{"k":"` +
		strings.Repeat("a", 1<<20) + `"}}]}},"results":[` + strings.Repeat(res+",", 499) + res + `]}]}`
	out := parseStr(t, doc, Options{})
	if len(out.Origins) != 500 {
		t.Fatalf("origins %d", len(out.Origins))
	}
	first := reflect.ValueOf(out.Origins[0].RuleProperties).UnsafePointer()
	for i, o := range out.Origins {
		if len(o.RuleProperties["k"]) != 1<<20+2 {
			t.Fatalf("origin %d: rule property missing", i)
		}
		if reflect.ValueOf(o.RuleProperties).UnsafePointer() != first {
			t.Fatalf("origin %d has its own rule property map", i)
		}
	}
}

func TestPathLengthLimit(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	q := strconv.Quote
	base := func(uri, ref string) string {
		return `"originalUriBaseIds":{"B":{"uri":` + q(uri) + `}},` + ref
	}
	viaBase := func(uri string) string {
		return `"results":[{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":` + q(uri) + `,"uriBaseId":"B"}}}]}]`
	}
	related := func(uri string) string {
		return `"results":[{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"}}}],` +
			`"relatedLocations":[{"physicalLocation":{"artifactLocation":{"uri":` + q(uri) + `}}}]}]`
	}
	note := func(uri string) string { return `"invocations":[` + noteAt(`{"uri":`+q(uri)+`}`) + `]` }
	cases := []struct {
		name, body string
		ok         bool
	}{
		{"finding at limit", `"results":[` + uriResult(long(maxPathBytes)) + `]`, true},
		{"finding over", `"results":[` + uriResult(long(maxPathBytes+1)) + `]`, false},
		{"blank over", `"results":[` + uriResult(strings.Repeat(" ", maxPathBytes+1)) + `]`, false},
		{"absolute at limit", `"results":[` + uriResult("/repo/"+long(maxPathBytes-6)) + `]`, true},
		{"related at limit", related(long(maxPathBytes)), true},
		{"related over", related(long(maxPathBytes + 1)), false},
		{"notification at limit", note(long(maxPathBytes)), true},
		{"notification over", note(long(maxPathBytes + 1)), false},
		{"joined at limit", base(long(maxPathBytes-2), viaBase("f")), true},
		{"joined over", base(long(maxPathBytes-1), viaBase("f")), false},
		{"base over, unused by absolute", base(long(maxPathBytes+1), viaBase("/repo/f")), true},
		{"base over", base(long(maxPathBytes+1), viaBase("f")), false},
		{"uriBaseId over", `"results":[{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"f","uriBaseId":` + q(long(maxPathBytes+1)) + `}}}]}]`, false},
		{"artifact index over", `"artifacts":[{"location":{"uri":` + q(long(maxPathBytes+1)) + `}}],"results":[{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"index":0}}}]}]`, false},
	}
	for _, raw := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s raw=%v", tc.name, raw), func(t *testing.T) {
				res, err := Parse(strings.NewReader(runDoc(tc.body)), Options{Root: "/repo", RawPaths: raw, Invocations: true})
				if tc.ok {
					if err != nil || len(res.Skipped) != 0 {
						t.Fatalf("want ok, got err %v", err)
					}
					return
				}
				if !errors.Is(err, errPathTooLong) || !strings.Contains(err.Error(), "4096 byte limit") {
					t.Fatalf("want length limit error, got %v", err)
				}
				if len(err.Error()) > 400 {
					t.Fatalf("error is %d bytes", len(err.Error()))
				}
			})
		}
	}
}

func TestHugeBaseURIFailsFast(t *testing.T) {
	loc := `{"physicalLocation":{"artifactLocation":{"uri":"f","uriBaseId":"B"}}}`
	n := `{"locations":[` + strings.Repeat(loc+",", 49) + loc + `]}`
	doc := runDoc(`"originalUriBaseIds":{"B":{"uri":"` + strings.Repeat("a", 1<<20) + `"}},` +
		`"invocations":[{"toolExecutionNotifications":[` + strings.Repeat(n+",", 149) + n + `]}]`)
	start := time.Now()
	_, err := Parse(strings.NewReader(doc), Options{Root: "/repo", Invocations: true})
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	if !errors.Is(err, errPathTooLong) {
		t.Fatalf("got %v", err)
	}
}

// A long base chain used by many results is walked once.
func TestBaseResolvedOnce(t *testing.T) {
	const depth, uses = 20_000, 5000
	var b strings.Builder
	b.WriteString(`"originalUriBaseIds":{`)
	for i := 0; i < depth; i++ {
		fmt.Fprintf(&b, `"b%d":{"uriBaseId":"b%d"},`, i, i+1)
	}
	fmt.Fprintf(&b, `"b%d":{"uri":"dir"}},"results":[`, depth)
	r := `{"ruleId":"R","locations":[{"physicalLocation":{"artifactLocation":{"uri":"f","uriBaseId":"b0"}}}]}`
	b.WriteString(strings.Repeat(r+",", uses-1) + r + `]`)
	start := time.Now()
	res := parseStr(t, runDoc(b.String()), Options{})
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	if len(res.Findings) != uses {
		t.Fatalf("findings %d, skipped %d", len(res.Findings), len(res.Skipped))
	}
}

func TestBaseCacheKeepsErrors(t *testing.T) {
	rn := &run{OriginalURIBaseIDs: map[string]artifactLoc{"A": {URIBaseID: "B"}, "B": {URIBaseID: "A"}}}
	for _, id := range []string{"A", "A", "B"} {
		if _, err := resolveBase(rn, id, map[string]bool{}); err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("%s: got %v", id, err)
		}
	}
	if len(rn.bases) != 2 {
		t.Fatalf("cached %d", len(rn.bases))
	}
}

func TestDriveLetterURIs(t *testing.T) {
	uris := []string{"file:///C:/etc/passwd", "file:///c:/repo/a.py", "/C:/x"}
	for _, goos := range []string{"linux", "windows"} {
		for _, local := range []bool{true, false} {
			for _, uri := range uris {
				t.Run(fmt.Sprintf("%s local=%v %s", goos, local, uri), func(t *testing.T) {
					win := windowsForm(false, local, goos)
					p, err := uriToPath(uri, false, win)
					if err != nil {
						t.Fatal(err)
					}
					if wantSlash := !win; strings.HasPrefix(p, "/") != wantSlash {
						t.Fatalf("path %q, win=%v", p, win)
					}
					if rel, err := makeRelative(p, "/repo", win); err == nil {
						t.Fatalf("accepted as %q", rel)
					}
				})
			}
		}
	}
	// A Windows root still accepts its own drive paths.
	p, err := uriToPath("file:///c:/repo/a.py", false, windowsForm(false, true, "windows"))
	if err != nil {
		t.Fatal(err)
	}
	if rel, err := makeRelative(p, "C:/repo", true); err != nil || rel != "a.py" {
		t.Fatalf("got %q %v", rel, err)
	}
}

// Through Parse, on the host OS.
func TestDriveLetterURIsParse(t *testing.T) {
	for _, uri := range []string{"file:///C:/etc/passwd", "file:///c:/repo/a.py", "/C:/x"} {
		for _, local := range []bool{true, false} {
			res := parseStr(t, runDoc(`"results":[`+uriResult(uri)+`]`), Options{Root: "/repo", LocalPaths: local})
			if len(res.Findings) != 0 || len(res.Skipped) != 1 {
				t.Fatalf("%s local=%v: findings %+v", uri, local, res.Findings)
			}
		}
	}
}

func TestNotificationLevelValidation(t *testing.T) {
	doc := func(level string) string {
		return notifDoc(`{"toolExecutionNotifications":[{"level":` + level + `}]}`)
	}
	res := parseStr(t, doc("null"), Options{Invocations: true})
	if len(res.Notifications) != 1 || res.Notifications[0].Level != "warning" {
		t.Fatalf("null: %+v", res.Notifications)
	}
	for _, bad := range []string{`""`, `"Error"`, `"ERROR"`, `" error"`, `"fatal"`, `5`, `true`} {
		if _, err := Parse(strings.NewReader(doc(bad)), Options{Invocations: true}); err == nil {
			t.Errorf("level %s accepted", bad)
		}
	}
}

func TestInvocationsOptIn(t *testing.T) {
	note := func(level, uri string) string {
		return `[{"toolExecutionNotifications":[{"level":"` + level + `","locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"}}}]}]}]`
	}
	cases := []struct {
		name, inv string
		fails     bool
		failed    bool // ExecutionFailed with the option on
	}{
		{name: "https note", inv: note("note", "https://example.invalid/x"), fails: true},
		{name: "outside root", inv: note("none", "file:///usr/lib/x"), fails: true},
		{name: "root directory", inv: note("warning", "file:///repo/"), fails: true},
		{name: "10001 none", inv: `[{"toolExecutionNotifications":[` + strings.Repeat(`{"level":"none"},`, 10000) + `{"level":"none"}]}]`, fails: true},
		{name: "object", inv: `{}`, fails: true},
		{name: "string flag", inv: `[{"executionSuccessful":"false"}]`, fails: true},
		{name: "number element", inv: `[5]`, fails: true},
		{name: "bad level", inv: `[{"toolExecutionNotifications":[{"level":"Error"}]}]`, fails: true},
		{name: "failed", inv: `[{"executionSuccessful":false}]`, failed: true},
		{name: "null", inv: `null`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := runDoc(`"results":[` + uriResult("a.go") + `],"invocations":` + tc.inv)
			off := parseStr(t, doc, Options{Root: "/repo"})
			if len(off.Findings) != 1 || off.Notifications != nil || off.ExecutionFailed {
				t.Fatalf("off: %+v", off)
			}
			on, err := Parse(strings.NewReader(doc), Options{Root: "/repo", Invocations: true})
			if tc.fails {
				if err == nil {
					t.Fatal("on: want error")
				}
				return
			}
			if err != nil || on.ExecutionFailed != tc.failed {
				t.Fatalf("on: %v %+v", err, on)
			}
		})
	}
}

// A repeated key cannot override a failure flag: the parse fails.
func TestRepeatedExecutionSuccessfulRejected(t *testing.T) {
	for _, body := range []string{
		`"invocations":[{"executionSuccessful":false,"ExecutionSuccessful":true}]`,
		`"invocations":[{"EXECUTIONSUCCESSFUL":false,"executionSuccessful":true}]`,
		`"invocations":[{"executionSuccessful":true,"executionsuccessful":false}]`,
		`"invocations":[{"executionSuccessful":false,"executionSuccessful":true}]`,
		`"invocations":[{"executionSuccessful":false,"executionSuccessful":null}]`,
		`"invocations":[{"executionSuccessful":"false","ExecutionSuccessful":true}]`,
	} {
		wantErr(t, runDoc(body), Options{Invocations: true}, "run 0:", "invocation 0:", "repeated key")
	}
	for _, body := range []string{
		`"invocations":[{"executionSuccessful":false}],"Invocations":[{"executionSuccessful":true}]`,
		`"invocations":[{"executionSuccessful":false}],"invocations":[]`,
	} {
		wantErr(t, runDoc(body), Options{Invocations: true}, "run 0:", `repeated key "invocations"`)
	}
	for _, bad := range []string{`"false"`, `0`, `{}`, `[]`} {
		wantErr(t, runDoc(`"invocations":[{"executionSuccessful":`+bad+`}]`), Options{Invocations: true}, "executionSuccessful is not a boolean")
	}
}

func TestRepeatedNotificationArraysRejected(t *testing.T) {
	body := `"invocations":[{"toolExecutionNotifications":[{"level":"error"}],"ToolExecutionNotifications":[]}]`
	wantErr(t, runDoc(body), Options{Invocations: true}, "run 0:", "invocation 0:", `repeated key "toolExecutionNotifications"`)
}

func TestInvocationCap(t *testing.T) {
	list := func(n int) string { return "[" + strings.Repeat("{},", n-1) + "{}]" }
	on := Options{Invocations: true}
	parseStr(t, runDoc(`"invocations":`+list(maxInvocations)), on)
	wantErr(t, runDoc(`"invocations":`+list(maxInvocations+1)), on, "more than 1000 invocations")
	// The cap is per run.
	one := `{"tool":{"driver":{"name":"T"}},"invocations":` + list(maxInvocations) + `}`
	parseStr(t, `{"version":"2.1.0","runs":[`+one+`,`+one+`]}`, on)
}

func TestEchoedInputTruncated(t *testing.T) {
	big := strings.Repeat("h", 4000)
	huge := strings.Repeat("h", 1<<20)
	digits := strings.Repeat("1", 1<<20)
	docs := map[string]string{
		"version":      `{"version":"` + huge + `"}`,
		"scheme":       runDoc(`"invocations":[` + noteAt(`{"uri":"`+big+`:x"}`) + `]`),
		"cycle":        runDoc(`"originalUriBaseIds":{"` + big + `":{"uriBaseId":"` + big + `"}},"invocations":[` + noteAt(`{"uri":"f","uriBaseId":"`+big+`"}`) + `]`),
		"level":        runDoc(`"invocations":[{"toolExecutionNotifications":[{"level":"` + huge + `"}]}]`),
		"number":       runDoc(`"results":[{"ruleIndex":` + digits + `}]`),
		"note number":  runDoc(`"invocations":[` + noteAt(`{"index":`+digits+`}`) + `]`),
		"entry number": runDoc(`"invocations":[{"toolExecutionNotifications":[{"message":` + digits + `}]}]`),
	}
	for name, doc := range docs {
		_, err := Parse(strings.NewReader(doc), Options{Invocations: true})
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if n := len(err.Error()); n > 600 {
			t.Errorf("%s: error is %d bytes", name, n)
		}
	}
	for name, body := range map[string]string{
		"kind":   `"results":[{"kind":"` + huge + `"}]`,
		"reason": `"results":[` + uriResult(big+":x") + `]`,
	} {
		res := parseStr(t, runDoc(body), Options{})
		if len(res.Skipped) != 1 || len(res.Skipped[0].Reason) > 300 || !strings.Contains(res.Skipped[0].Reason, echoMarker) {
			t.Errorf("%s: skip reason not truncated", name)
		}
	}
	var te *json.UnmarshalTypeError
	if _, err := Parse(strings.NewReader(docs["number"]), Options{}); !errors.As(err, &te) {
		t.Errorf("type error lost: %v", err)
	}
	if got := clip(strings.Repeat("é", 150)); got != strings.Repeat("é", 100)+echoMarker {
		t.Errorf("clip splits runes: %q", got)
	}
}
