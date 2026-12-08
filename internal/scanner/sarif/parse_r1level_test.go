package sarif

import (
	"runtime"
	"strings"
	"testing"
)

func wantErr(t *testing.T, doc string, opt Options, parts ...string) {
	t.Helper()
	_, err := Parse(strings.NewReader(doc), opt)
	if err == nil {
		t.Errorf("%s: accepted", clip(doc))
		return
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("%s: error %q lacks %q", clip(doc), err, p)
		}
	}
}

var repeatedLevels = []string{
	`"level":"error","Level":"note"`,
	`"Level":"note","level":"error"`,
	`"level":"note","Level":"error"`,
	`"level":"error","level":"note"`,
	`"level":"error","LEVEL":null`,
	`"level":5,"level":"note"`,
	`"level":"bogus","Level":"note"`,
	`"level":"error","Level":"note"`,
}

func TestRepeatedNotificationLevel(t *testing.T) {
	on := Options{Invocations: true}
	for _, keys := range repeatedLevels {
		body := `"invocations":[{},{"toolConfigurationNotifications":[{},{` + keys + `}]}]`
		wantErr(t, runDoc(body), on, "run 0:", "invocation 1:", "toolConfigurationNotifications:", "notification 1:", `repeated key "level"`)
	}
}

func TestRepeatedResultLevel(t *testing.T) {
	for _, keys := range repeatedLevels {
		body := `"results":[` + uriResult("a.go") + `,{` + keys + `}]`
		wantErr(t, runDoc(body), Options{}, "run 0: result 1:", `repeated key "level"`)
	}
}

func TestRepeatedOtherKeys(t *testing.T) {
	for body, key := range map[string]string{
		`"results":[{"kind":"fail","Kind":"pass"}]`:                                `"kind"`,
		`"results":[{"suppressions":[{"kind":"inSource"}],"Suppressions":[]}]`:     `"suppressions"`,
		`"results":[{"suppressions":[{"status":"rejected","Status":"accepted"}]}]`: `suppression: repeated key "status"`,
		`"results":[{"properties":{},"Properties":{}}]`:                            `"properties"`,
		`"results":[{"ruleId":"a","ruleID":"b"}]`:                                  `"ruleId"`,
		`"results":[{"locations":[],"locations":[]}]`:                              `"locations"`,
	} {
		wantErr(t, runDoc(body), Options{}, "run 0: result 0:", key)
	}
	for rules, key := range map[string]string{
		`{},{"defaultConfiguration":{"level":"error","Level":"note"}}`:            `defaultConfiguration: repeated key "level"`,
		`{},{"defaultConfiguration":{"level":"error"},"DefaultConfiguration":{}}`: `"defaultConfiguration"`,
		`{},{"properties":{},"Properties":{}}`:                                    `"properties"`,
	} {
		doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[` + rules + `]}}}]}`
		wantErr(t, doc, Options{}, "run 0: rule 1:", key)
	}
	on := Options{Invocations: true}
	wantErr(t, runDoc(`"invocations":[{"toolExecutionNotifications":[{"level":"error","locations":[],"Locations":[]}]}]`), on, `repeated key "locations"`)
	wantErr(t, `{"version":"2.1.0","runs":[],"Runs":[]}`, on, `repeated key "runs"`)
}

func TestNestedAndSingleLevelAccepted(t *testing.T) {
	nested := `"properties":{"level":"note","Level":"x","o":{"level":1,"level":2}},"message":{"text":"} ] \" \\","level":"x"}`
	res := parseStr(t, runDoc(`"results":[{"ruleId":"r","level":"error",`+nested+`,"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"}}}]}]`), Options{})
	if len(res.Origins) != 1 || res.Origins[0].Level != "error" {
		t.Fatalf("result: %+v", res)
	}
	res = parseStr(t, runDoc(`"invocations":[ { "toolExecutionNotifications" : [ { `+nested+` , "level" : "error" } , null ] } , null ]`), Options{Invocations: true})
	if len(res.Notifications) != 1 || res.Notifications[0].Level != "error" {
		t.Fatalf("notification: %+v", res.Notifications)
	}
}

func TestURILimitNamesResult(t *testing.T) {
	doc := runDoc(`"results":[` + uriResult("a.go") + `,` + uriResult(strings.Repeat("a", maxPathBytes+1)) + `]`)
	wantErr(t, doc, Options{Root: "/repo"}, "run 0: result 1:", "4096 byte limit")
}

func parseAlloc(t *testing.T, doc string, opt Options) uint64 {
	t.Helper()
	r := strings.NewReader(doc)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := Parse(r, opt)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	return after.TotalAlloc - before.TotalAlloc
}

// Without the option a large invocations array must cost no more than any
// other ignored field. The array is within every limit, so decoding it would
// succeed and show up only as allocation.
func TestInvocationsOffAllocatesNothingExtra(t *testing.T) {
	note := `{"message":{"text":"` + strings.Repeat("m", 1000) + `"}}`
	inv := `{"toolExecutionNotifications":[` + strings.Repeat(note+",", 8) + note + `]}`
	array := `[` + strings.Repeat(inv+",", maxInvocations-1) + inv + `]`
	ignored := parseAlloc(t, runDoc(`"ignored_xx":`+array), Options{})
	off := parseAlloc(t, runDoc(`"invocations":`+array), Options{})
	on := parseAlloc(t, runDoc(`"invocations":`+array), Options{Invocations: true})
	t.Logf("input %d bytes; allocated: ignored field %d, off %d, on %d", len(array), ignored, off, on)
	const slack = 1 << 20
	if off > ignored+slack {
		t.Errorf("off allocated %d, ignored field %d", off, ignored)
	}
}

// With the option, exceeding a limit must not first copy the whole array.
func TestInvocationLimitsAppliedWhileDecoding(t *testing.T) {
	list := `[{"toolExecutionNotifications":[` + strings.Repeat(`{"level":"error"},`, 2_000_000) + `{"level":"error"}]}]`
	ignored := parseAlloc(t, runDoc(`"ignored_xx":`+list), Options{})
	doc := runDoc(`"invocations":` + list)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	wantErr(t, doc, Options{Invocations: true}, "more than 10000 notifications")
	runtime.ReadMemStats(&after)
	on := after.TotalAlloc - before.TotalAlloc
	t.Logf("input %d bytes; allocated: ignored field %d, on %d", len(list), ignored, on)
	// The allowance covers decoding the items up to the limit.
	if on > ignored+16<<20 {
		t.Errorf("on allocated %d, ignored field %d", on, ignored)
	}
}
