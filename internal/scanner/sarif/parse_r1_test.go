package sarif

import (
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

func TestWindowsForm(t *testing.T) {
	cases := []struct {
		name                 string
		rawPaths, localPaths bool
		goos                 string
		want                 bool
	}{
		{name: "default posix", rawPaths: false, localPaths: false, goos: "darwin", want: true},
		{name: "default windows", rawPaths: false, localPaths: false, goos: "windows", want: true},
		{name: "raw posix", rawPaths: true, localPaths: false, goos: "linux", want: false},
		{name: "raw windows", rawPaths: true, localPaths: false, goos: "windows", want: true},
		{name: "local posix", rawPaths: false, localPaths: true, goos: "darwin", want: false},
		{name: "local windows", rawPaths: false, localPaths: true, goos: "windows", want: true},
		{name: "local raw posix", rawPaths: true, localPaths: true, goos: "linux", want: false},
		{name: "local raw windows", rawPaths: true, localPaths: true, goos: "windows", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := windowsForm(tc.rawPaths, tc.localPaths, tc.goos); got != tc.want {
				t.Fatalf("windowsForm(%v, %v, %q) = %v, want %v", tc.rawPaths, tc.localPaths, tc.goos, got, tc.want)
			}
		})
	}
}

// The Windows branch of uriToPath, reached on any OS through windowsForm.
func TestUriToPathWindowsForm(t *testing.T) {
	cases := []struct {
		name, raw string
		literal   bool
		goos      string
		want      string
	}{
		{name: "local windows separator", raw: `src\a.go`, goos: "windows", want: "src/a.go"},
		{name: "local posix literal backslash", raw: `src\a.go`, goos: "darwin", want: `src\a.go`},
		{name: "raw windows separator", raw: `src\a.go`, literal: true, goos: "windows", want: "src/a.go"},
		{name: "raw posix literal backslash", raw: `src\a.go`, literal: true, goos: "linux", want: `src\a.go`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			win := windowsForm(tc.literal, !tc.literal, tc.goos)
			got, err := uriToPath(tc.raw, tc.literal, win)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

// LocalPaths changes only the backslash rule; the default must stay as before.
func TestLocalPathsBackslash(t *testing.T) {
	doc := one(resAt(`src\a.go`), "")
	// Without LocalPaths the historical rule applies: backslash is a separator.
	def := parseStr(t, doc, Options{Root: "/repo"})
	if len(def.Findings) != 1 || def.Findings[0].Location.Path != "src/a.go" {
		t.Fatalf("default: got %+v", def.Findings)
	}
	local := parseStr(t, doc, Options{Root: "/repo", LocalPaths: true})
	if len(local.Findings) != 1 {
		t.Fatalf("local: skipped %v", local.Skipped)
	}
	want := "src/a.go"
	if runtime.GOOS != "windows" {
		want = `src\a.go` // a literal character on POSIX
	}
	if got := local.Findings[0].Location.Path; got != want {
		t.Fatalf("local: got %q want %q", got, want)
	}
}

func notifDoc(invocations string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":[],"invocations":[` + invocations + `]}]}`
}

func TestNotificationsBothArrays(t *testing.T) {
	doc := notifDoc(`{"executionSuccessful":true,` +
		`"toolExecutionNotifications":[{"level":"error","message":{"text":"  boom  "},` +
		`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.go"}}}]}],` +
		`"toolConfigurationNotifications":[{"level":"error","message":{"text":"config"}}]}`)
	res := parseStr(t, doc, Options{Root: "/repo", Invocations: true})
	want := []Notification{
		{Level: "error", Message: "boom", Paths: []string{"src/a.go"}},
		{Level: "error", Message: "config"},
	}
	if !reflect.DeepEqual(res.Notifications, want) {
		t.Fatalf("got %+v\nwant %+v", res.Notifications, want)
	}
}

func TestNotificationLevels(t *testing.T) {
	cases := []struct{ level, want string }{
		{level: "", want: "warning"},
		{level: "none", want: "none"},
		{level: "note", want: "note"},
		{level: "warning", want: "warning"},
		{level: "error", want: "error"},
	}
	for _, tc := range cases {
		t.Run(tc.level, func(t *testing.T) {
			lv := ""
			if tc.level != "" {
				lv = `"level":"` + tc.level + `",`
			}
			doc := notifDoc(`{"toolConfigurationNotifications":[{` + lv + `"message":{"text":"m"}}]}`)
			res := parseStr(t, doc, Options{Invocations: true})
			if tc.want != "error" {
				if len(res.Notifications) != 0 {
					t.Fatalf("ignored level %q yielded %+v", tc.want, res.Notifications)
				}
				return
			}
			if len(res.Notifications) != 1 || res.Notifications[0].Level != tc.want {
				t.Fatalf("got %+v want level %q", res.Notifications, tc.want)
			}
		})
	}
}

func TestNotificationPathErrors(t *testing.T) {
	cases := []struct{ name, uri string }{
		{name: "traversal", uri: "../secret"},
		{name: "outside absolute", uri: "/etc/passwd"},
		{name: "remote URI", uri: "file://server/share/x.go"},
		{name: "bad escape", uri: "a%zz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := notifDoc(`{"toolExecutionNotifications":[{"level":"error","message":{"text":"m"},` +
				`"locations":[{"physicalLocation":{"artifactLocation":{"uri":` + strconv.Quote(tc.uri) + `}}}]}]}`)
			_, err := Parse(strings.NewReader(doc), Options{Root: "/repo", Invocations: true})
			if err == nil || !strings.Contains(err.Error(), "notification") {
				t.Fatalf("want notification path error, got %v", err)
			}
		})
	}
}

func TestNotificationLocationWithoutArtifact(t *testing.T) {
	doc := notifDoc(`{"toolExecutionNotifications":[{"level":"error","message":{"text":"m"},` +
		`"locations":[{"message":{"text":"no physical"}},{"physicalLocation":{"region":{"startLine":3}}}]}]}`)
	res := parseStr(t, doc, Options{Root: "/repo", Invocations: true})
	if len(res.Notifications) != 1 || res.Notifications[0].Paths != nil {
		t.Fatalf("got %+v", res.Notifications)
	}
}

func TestExecutionFailed(t *testing.T) {
	cases := []struct {
		name, inv string
		want      bool
	}{
		{name: "false", inv: `{"executionSuccessful":false}`, want: true},
		{name: "true", inv: `{"executionSuccessful":true}`, want: false},
		{name: "absent", inv: `{}`, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := parseStr(t, notifDoc(tc.inv), Options{Invocations: true})
			if res.ExecutionFailed != tc.want {
				t.Fatalf("ExecutionFailed = %v, want %v", res.ExecutionFailed, tc.want)
			}
		})
	}
	// One failed invocation among successful ones still counts.
	res := parseStr(t, notifDoc(`{"executionSuccessful":true},{"executionSuccessful":false}`), Options{Invocations: true})
	if !res.ExecutionFailed {
		t.Fatal("second invocation failed but ExecutionFailed is false")
	}
}

// Origins must stay aligned with Findings even after skips and sorting.
func TestOriginsAligned(t *testing.T) {
	results := []string{
		// b.go rule Z: sorts last
		`{"ruleId":"Z","level":"error","message":{"text":"m"},"properties":{"id":"Z"},` +
			`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.go"},"region":{"startLine":1}}}]}`,
		// skipped: kind pass is not a failure; must leave no origin
		`{"ruleId":"SKIP","kind":"pass","message":{"text":"m"},"properties":{"id":"SKIP"},` +
			`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1}}}]}`,
		// a.go rule A: sorts first
		`{"ruleId":"A","level":"note","message":{"text":"m"},"properties":{"id":"A"},` +
			`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":9}}}]}`,
		// no location: skipped, no origin
		`{"ruleId":"NOLOC","level":"error","message":{"text":"m"},"properties":{"id":"NOLOC"}}`,
	}
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` +
		`{"id":"Z","defaultConfiguration":{"level":"error"},"properties":{"owner":"zed"}},` +
		`{"id":"A","defaultConfiguration":{"level":"note"},"properties":{"owner":"ay"}}` +
		`]}},"results":[` + strings.Join(results, ",") + `]}]}`
	res := parseStr(t, doc, Options{Root: "/repo"})
	if len(res.Findings) != 2 {
		t.Fatalf("findings %d, want 2; skipped %v", len(res.Findings), res.Skipped)
	}
	if len(res.Origins) != len(res.Findings) {
		t.Fatalf("len(Origins)=%d len(Findings)=%d", len(res.Origins), len(res.Findings))
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("skipped %d, want 2", len(res.Skipped))
	}
	for i, f := range res.Findings {
		o := res.Origins[i]
		var id string
		if err := json.Unmarshal(o.Properties["id"], &id); err != nil || id != f.EngineRuleID {
			t.Fatalf("finding %d (%s) has origin id %q (%v)", i, f.EngineRuleID, id, err)
		}
	}
	// Rule-level data comes from the matching rule.
	if o := res.Origins[0]; o.RuleLevel != "note" || string(o.RuleProperties["owner"]) != `"ay"` {
		t.Fatalf("origin for A: %+v", o)
	}
	if o := res.Origins[1]; o.RuleLevel != "error" || o.Level != "error" || string(o.RuleProperties["owner"]) != `"zed"` {
		t.Fatalf("origin for Z: %+v", o)
	}
}

func TestSortAlignedMatchesSortFindings(t *testing.T) {
	var fs []model.Finding
	var os []Origin
	for i := 0; i < 60; i++ {
		f := model.Finding{
			EngineID:     []string{"e1", "e2"}[i%2],
			EngineRuleID: fmt.Sprintf("r%d", (i*7)%5),
			Location: model.Location{
				Path:        fmt.Sprintf("p%d.go", (i*3)%4),
				StartLine:   (i * 11) % 3,
				StartColumn: (i * 5) % 2,
			},
			// Unique per finding, so each origin tag identifies exactly one finding.
			Message: fmt.Sprintf("m%d-%d", (i*13)%6, i),
		}
		fs = append(fs, f)
		os = append(os, Origin{Level: strconv.Itoa(i)})
	}
	orig := append([]model.Finding(nil), fs...)
	want := append([]model.Finding(nil), fs...)
	model.SortFindings(want)

	sortAligned(fs, os)
	if !reflect.DeepEqual(fs, want) {
		t.Fatal("sortAligned order differs from model.SortFindings")
	}
	// Origin i was tagged with the original index of the finding it belongs to.
	for i := range fs {
		tag, err := strconv.Atoi(os[i].Level)
		if err != nil || tag < 0 || tag >= len(orig) {
			t.Fatalf("bad origin tag %q at %d", os[i].Level, i)
		}
		if !reflect.DeepEqual(fs[i], orig[tag]) {
			t.Fatalf("origin %d does not describe finding %d after sort", i, i)
		}
	}
}

func TestOriginPropertiesKeptAsRaw(t *testing.T) {
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` +
		`{"id":"R","properties":{"cwe":[ "CWE-79" ]}}]}},"results":[` +
		`{"ruleId":"R","level":"error","message":{"text":"m"},"properties":{"score": 9.5,"nested":{"a": 1}},` +
		`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1}}}]}]}]}`
	res := parseStr(t, doc, Options{Root: "/repo"})
	if len(res.Origins) != 1 {
		t.Fatalf("origins %d", len(res.Origins))
	}
	o := res.Origins[0]
	if string(o.Properties["score"]) != "9.5" || string(o.Properties["nested"]) != `{"a": 1}` {
		t.Fatalf("result props %s", o.Properties)
	}
	if string(o.RuleProperties["cwe"]) != `[ "CWE-79" ]` {
		t.Fatalf("rule props %s", o.RuleProperties)
	}
}

func TestOriginNoPropertiesIsNil(t *testing.T) {
	res := parseStr(t, one(resAt("a.go"), ""), Options{Root: "/repo"})
	if len(res.Origins) != 1 || res.Origins[0].Properties != nil || res.Origins[0].RuleProperties != nil {
		t.Fatalf("got %+v", res.Origins)
	}
}

// A hostile file must not allocate unbounded notifications.
func TestNotificationCap(t *testing.T) {
	build := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"toolConfigurationNotifications":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"level":"error","message":{"text":"m"}}`)
		}
		b.WriteString(`]}`)
		return notifDoc(b.String())
	}
	if _, err := Parse(strings.NewReader(build(maxNotificationItems)), Options{Invocations: true}); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	_, err := Parse(strings.NewReader(build(maxNotificationItems+1)), Options{Invocations: true})
	if err == nil || !strings.Contains(err.Error(), "more than 10000") {
		t.Fatalf("over the cap: got %v", err)
	}
}

// Locations count against the same budget as notifications.
func TestNotificationLocationCap(t *testing.T) {
	build := func(locs int) string {
		var b strings.Builder
		b.WriteString(`{"toolExecutionNotifications":[{"level":"error","message":{"text":"m"},"locations":[`)
		for i := 0; i < locs; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{"message":{"text":"x"}}`)
		}
		b.WriteString(`]}]}`)
		return notifDoc(b.String())
	}
	// 1 notification plus 9,999 locations is exactly the cap.
	if _, err := Parse(strings.NewReader(build(maxNotificationItems-1)), Options{Invocations: true}); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if _, err := Parse(strings.NewReader(build(maxNotificationItems)), Options{Invocations: true}); err == nil {
		t.Fatal("over the cap: want error")
	}
}

func TestNotificationPathCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"toolExecutionNotifications":[{"level":"error","message":{"text":"m"},"locations":[`)
	for i := 0; i <= maxNotificationPaths; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"physicalLocation":{"artifactLocation":{"uri":"f.go"}}}`)
	}
	b.WriteString(`]}]}`)
	_, err := Parse(strings.NewReader(notifDoc(b.String())), Options{Root: "/repo", Invocations: true})
	if err == nil || !strings.Contains(err.Error(), "more than 50 paths") {
		t.Fatalf("got %v", err)
	}
}
