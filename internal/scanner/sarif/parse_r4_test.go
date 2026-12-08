package sarif

import (
	"reflect"
	"strings"
	"testing"
)

func r4NoteDoc(execution, configuration string) string {
	return runDoc(`"results":[` + resAt("a.go") + `],"invocations":[{"toolExecutionNotifications":[` + execution + `],"toolConfigurationNotifications":[` + configuration + `]}]`)
}

func TestOtherNotificationsKept(t *testing.T) {
	opt := Options{Root: "/repo", Invocations: true}
	outside := `"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///outside/a.go"}}}]`
	doc := r4NoteDoc(
		`{"message":{"text":"  one\u001b[31m\u202e \nx\ty  "},"descriptor":{"id":"D\n\u00001"},`+outside+`},`+
			`{"level":"error","message":{"text":"bad"},"descriptor":{"id":"E"}},`+
			`{"level":"note","message":{"text":"two"}}`,
		`{"level":"none","descriptor":{"id":"D3"}}`)
	got := parseStr(t, doc, opt)
	want := []Notification{
		{Level: "warning", Message: "one[31m\nx\ty", DescriptorID: "D1"},
		{Level: "note", Message: "two"},
		{Level: "none", DescriptorID: "D3"},
	}
	if !reflect.DeepEqual(got.OtherNotifications, want) || got.OtherNotificationsOverflow {
		t.Fatalf("other %+v", got.OtherNotifications)
	}
	if !reflect.DeepEqual(got.Notifications, []Notification{{Level: "error", Message: "bad"}}) {
		t.Fatalf("error %+v", got.Notifications)
	}
	off := parseStr(t, doc, Options{Root: "/repo"})
	if len(off.OtherNotifications) != 0 {
		t.Fatalf("invocations off: %+v", off.OtherNotifications)
	}
}

func TestOtherNotificationsNeverFail(t *testing.T) {
	cases := []struct {
		name, item string
		want       Notification
	}{
		{"message type", `{"level":"note","message":5,"descriptor":{"id":"D"}}`, Notification{Level: "note", DescriptorID: "D"}},
		{"descriptor type", `{"level":"note","message":{"text":"m"},"descriptor":[1]}`, Notification{Level: "note", Message: "m"}},
		{"repeated message", `{"level":"note","message":{"text":"a"},"message":{"text":"b"}}`, Notification{Level: "note"}},
		{"locations type", `{"level":"note","locations":7}`, Notification{Level: "note"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseStr(t, r4NoteDoc(tc.item, ""), Options{Root: "/repo", Invocations: true})
			if !reflect.DeepEqual(got.OtherNotifications, []Notification{tc.want}) {
				t.Fatalf("%+v", got.OtherNotifications)
			}
		})
	}
}

func TestOtherNotificationsLimits(t *testing.T) {
	opt := Options{Root: "/repo", Invocations: true}
	long := strings.Repeat("é", maxMessageBytes)
	got := parseStr(t, r4NoteDoc(`{"message":{"text":"`+long+`"},"descriptor":{"id":"`+long+`"}}`, ""), opt)
	n := got.OtherNotifications[0]
	if len(n.Message) != maxMessageBytes || len(n.DescriptorID) != maxRuleIDBytes {
		t.Fatalf("lengths %d %d", len(n.Message), len(n.DescriptorID))
	}
	many := func(n int) string { return strings.Repeat(`{"level":"note"},`, n-1) + `{"level":"note"}` }
	got = parseStr(t, r4NoteDoc(many(maxNotificationItems), ""), opt)
	if len(got.OtherNotifications) != maxNotificationItems || got.OtherNotificationsOverflow {
		t.Fatalf("at limit: %d %v", len(got.OtherNotifications), got.OtherNotificationsOverflow)
	}
	// The limit is shared by both arrays.
	got = parseStr(t, r4NoteDoc(many(maxNotificationItems), `{"level":"none"}`), opt)
	if len(got.OtherNotifications) != maxNotificationItems || !got.OtherNotificationsOverflow {
		t.Fatalf("past limit: %d %v", len(got.OtherNotifications), got.OtherNotificationsOverflow)
	}
}
