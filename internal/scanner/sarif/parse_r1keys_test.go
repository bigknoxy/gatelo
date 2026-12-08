package sarif

import (
	"strings"
	"testing"
)

// logDoc builds a log with one run from the members of its driver and run.
func logDoc(driver, run string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"` + driver + `}}` + run + `}]}`
}

func TestRepeatedKeyPerObject(t *testing.T) {
	result := func(body string) string { return logDoc("", `,"results":[{},{`+body+`}]`) }
	loc := func(body string) string { return result(`"locations":[{},{` + body + `}]`) }
	phys := func(body string) string { return loc(`"physicalLocation":{` + body + `}`) }
	rules := func(body string) string { return logDoc(`,"rules":[{},{`+body+`}]`, "") }
	note := func(body string) string {
		return logDoc("", `,"invocations":[{},{"toolExecutionNotifications":[{},{"level":"error",`+body+`}]}]`)
	}
	const r1, l1 = "run 0: result 1:", "run 0: result 1: location:"
	const n1 = "run 0: invocations: invocation 1: toolExecutionNotifications: notification 1:"
	on := Options{Invocations: true}
	// Each case holds %a and %b: the key and a case-folded form of it.
	for _, tc := range []struct {
		name, key, doc string
		opt            Options
		where          string
	}{
		{"log version", "version", `{%a:"2.1.0",%b:"2.1.0","runs":[]}`, Options{}, "sarif:"},
		{"log runs", "runs", `{"version":"2.1.0",%a:[],%b:[]}`, Options{}, "sarif:"},
		{"log runs, invocations on", "runs", `{"version":"2.1.0",%a:[],%b:[]}`, on, "sarif:"},
		{"run results", "results", logDoc("", `,%a:[],%b:[]`), Options{}, "run 0:"},
		{"run tool", "tool", `{"version":"2.1.0","runs":[{%a:{"driver":{"name":"T"}},%b:{}}]}`, Options{}, "run 0:"},
		{"run artifacts", "artifacts", logDoc("", `,%a:[],%b:[]`), Options{}, "run 0:"},
		{"run originalUriBaseIds", "originalUriBaseIds", logDoc("", `,%a:{},%b:{}`), Options{}, "run 0:"},
		{"run invocations, off", "invocations", logDoc("", `,%a:[],%b:[]`), Options{}, "run 0:"},
		{"run invocations, on", "invocations", logDoc("", `,%a:[],%b:[]`), on, "run 0:"},
		{"tool", "driver", `{"version":"2.1.0","runs":[{"tool":{%a:{"name":"T"},%b:{}}}]}`, Options{}, "run 0: tool:"},
		{"driver", "rules", logDoc(`,%a:[],%b:[]`, ""), Options{}, "run 0: tool: driver:"},
		{"rule", "id", rules(`%a:"a",%b:"b"`), Options{}, "run 0: rule 1:"},
		{"rule defaultConfiguration", "level", rules(`"defaultConfiguration":{%a:"error",%b:"note"}`), Options{}, "run 0: rule 1: defaultConfiguration:"},
		{"rule shortDescription", "text", rules(`"shortDescription":{%a:"a",%b:"b"}`), Options{}, "run 0: rule 1: shortDescription:"},
		{"rule message string", "text", rules(`"messageStrings":{"m":{%a:"a",%b:"b"}}`), Options{}, "run 0: rule 1: messageStrings:"},
		{"rule properties", "security-severity", rules(`"properties":{%a:"9.5",%b:"1"}`), Options{}, "run 0: rule 1: properties:"},
		{"global message string", "text", logDoc(`,"globalMessageStrings":{"m":{%a:"a",%b:"b"}}`, ""), Options{}, "run 0: tool: driver: globalMessageStrings:"},
		{"result", "ruleId", result(`%a:"a",%b:"b"`), Options{}, r1},
		{"result message", "text", result(`"message":{%a:"a",%b:"b"}`), Options{}, r1 + " message:"},
		{"result rule reference", "index", result(`"rule":{%a:0,%b:1}`), Options{}, r1 + " rule:"},
		{"result properties", "security-severity", result(`"properties":{%a:"9.5",%b:"1"}`), Options{}, r1 + " properties:"},
		{"suppression", "status", result(`"suppressions":[{%a:"rejected",%b:"accepted"}]`), Options{}, r1 + " suppression:"},
		{"location", "physicalLocation", loc(`%a:{},%b:{}`), Options{}, l1},
		{"location message", "text", loc(`"message":{%a:"a",%b:"b"}`), Options{}, l1 + " message:"},
		{"related location", "message", result(`"relatedLocations":[{%a:{},%b:{}}]`), Options{}, r1 + " relatedLocation:"},
		{"physicalLocation", "region", phys(`%a:{},%b:{}`), Options{}, l1 + " physicalLocation:"},
		{"artifactLocation", "uri", phys(`"artifactLocation":{%a:"a",%b:"b"}`), Options{}, l1 + " physicalLocation: artifactLocation:"},
		{"region", "startLine", phys(`"region":{%a:1,%b:2}`), Options{}, l1 + " physicalLocation: region:"},
		{"artifact", "location", logDoc("", `,"artifacts":[{%a:{},%b:{}}]`), Options{}, "run 0: artifact:"},
		{"artifact location", "index", logDoc("", `,"artifacts":[{"location":{%a:0,%b:1}}]`), Options{}, "run 0: artifact: location:"},
		{"base id entry", "uriBaseId", logDoc("", `,"originalUriBaseIds":{"S":{%a:"a",%b:"b"}}`), Options{}, "run 0: originalUriBaseIds:"},
		{"invocation", "executionSuccessful", logDoc("", `,"invocations":[{},{%a:false,%b:true}]`), on, "run 0: invocations: invocation 1:"},
		{"invocation array", "toolConfigurationNotifications", logDoc("", `,"invocations":[{%a:[],%b:[]}]`), on, "run 0: invocations: invocation 0:"},
		{"notification", "message", note(`%a:{},%b:{}`), on, n1},
		{"notification message", "text", note(`"message":{%a:"a",%b:"b"}`), on, n1 + " message:"},
		{"notification location", "physicalLocation", note(`"locations":[{%a:{},%b:{}}]`), on, n1 + " location:"},
		{"notification region", "endLine", note(`"locations":[{"physicalLocation":{"region":{%a:1,%b:2}}}]`), on, n1 + " location: physicalLocation: region:"},
	} {
		folded := strings.ToUpper(tc.key[:1]) + tc.key[1:]
		for form, second := range map[string]string{"exact": tc.key, "folded": folded, "upper": strings.ToUpper(tc.key)} {
			doc := strings.NewReplacer("%a", `"`+tc.key+`"`, "%b", `"`+second+`"`).Replace(tc.doc)
			t.Run(tc.name+"/"+form, func(t *testing.T) {
				wantErr(t, doc, tc.opt, tc.where, `repeated key "`+tc.key+`"`)
			})
		}
	}
}

// Keys of maps looked up by id are read exactly: only an exact repeat, however
// it is written, is one the decoder would merge.
func TestRepeatedMapKeys(t *testing.T) {
	for doc, key := range map[string]string{
		logDoc("", `,"originalUriBaseIds":{"S":{},"S":{}}`):                `"S"`,
		logDoc("", `,"originalUriBaseIds":{"S":{},"\u0053":{}}`):           `"S"`,
		logDoc(`,"globalMessageStrings":{"m":{},"m":{}}`, ""):              `"m"`,
		logDoc(`,"rules":[{"messageStrings":{"m":{},"m":{}}}]`, ""):        `"m"`,
		logDoc("", `,"results":[{"fingerprints":{"f":"1","f":"2"}}]`):      `"f"`,
		logDoc("", `,"results":[{"partialFingerprints":{"p":"","p":""}}]`): `"p"`,
	} {
		wantErr(t, doc, Options{}, "run 0:", "repeated key "+key)
	}
	parseStr(t, logDoc(`,"globalMessageStrings":{"m":{},"M":{}}`,
		`,"originalUriBaseIds":{"S":{},"s":{}},"results":[{"fingerprints":{"f":"1","F":"2"}}]`), Options{})
}

func TestEscapedKeyIsRepeat(t *testing.T) {
	wantErr(t, `{"version":"2.1.0","runs":[],"\u0072uns":[]}`, Options{}, `repeated key "runs"`)
	wantErr(t, logDoc("", `,"results":[],"re\u017fults":[]`), Options{}, `repeated key "results"`)
}

func TestHiddenFindingsRejected(t *testing.T) {
	for _, opt := range []Options{{}, {Invocations: true}} {
		wantErr(t, logDoc("", `,"results":[`+uriResult("a.go")+`],"Results":[]`), opt, "run 0:", `repeated key "results"`)
	}
}

// Keys that are never read may repeat, in every object.
func TestUnknownRepeatedKeysAccepted(t *testing.T) {
	const x = `"x":1,"x":2,"X":{"level":1,"level":2}`
	const o = `{` + x + `}`
	loc := `{` + x + `,"message":` + o + `,"physicalLocation":{` + x + `,"artifactLocation":{"uri":"a.go",` + x + `},"region":{"startLine":3,` + x + `}}}`
	doc := `{` + x + `,"version":"2.1.0","runs":[{` + x + `,"properties":{"results":1,"results":2},` +
		`"tool":{` + x + `,"driver":{"name":"T",` + x + `,"properties":{"security-severity":1,"security-severity":2},` +
		`"rules":[{"id":"r",` + x + `,"defaultConfiguration":` + o + `,"shortDescription":` + o + `,"properties":` + o + `}]}},` +
		`"artifacts":[{` + x + `,"location":` + o + `}],` +
		`"invocations":[{` + x + `,"toolExecutionNotifications":[{"level":"error",` + x + `,"message":` + o + `,"locations":[` + loc + `]}]}],` +
		`"results":[{"ruleId":"r",` + x + `,"rule":` + o + `,"message":{"text":"m",` + x + `},"properties":` + o + `,` +
		`"suppressions":[{"kind":"external",` + x + `}],"locations":[` + loc + `],"relatedLocations":[` + loc + `]}]}]}`
	for _, opt := range []Options{{}, {Invocations: true}} {
		res := parseStr(t, doc, opt)
		if len(res.Findings) != 1 || res.Findings[0].Location.StartLine != 3 {
			t.Fatalf("got %+v", res)
		}
		if opt.Invocations && len(res.Notifications) != 1 {
			t.Fatalf("notifications: %+v", res.Notifications)
		}
	}
	// Without the option the contents of invocations are not read at all.
	parseStr(t, logDoc("", `,"invocations":[{"executionSuccessful":false,"executionSuccessful":true}]`), Options{})
}
