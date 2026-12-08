//go:build !windows

package runner

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"gatelo/internal/scanner/sarif"
)

func TestR4ValidatorReceivesWarningNotification(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	inv := `{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"warning","message":{"text":"careful"},"descriptor":{"id":"W1"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///outside/x"}}}]}]}`
	var got []sarif.Notification
	a := r4Hook{validate: func(v Validation) ([]string, error) {
		got = v.Notifications
		return nil, nil
	}}
	r := r2Run(t, a, root, r2Doc(inv, r2Result("f.txt")), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
	want := []sarif.Notification{{Level: "warning", Message: "careful", DescriptorID: "W1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("notifications %+v", got)
	}
}

func TestR4TooManyNotificationsFailsRun(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	doc := func(n int) string {
		items := strings.Repeat(`{"level":"warning"},`, n-1) + `{"level":"warning"}`
		return r2Doc(`{"toolExecutionNotifications":[`+items+`]}`, r2Result("f.txt"))
	}
	var calls, seen int
	a := r4Hook{validate: func(v Validation) ([]string, error) {
		calls++
		seen = len(v.Notifications)
		return nil, nil
	}}
	if r := r2Run(t, a, root, doc(10_000), Options{}); r.Status != StatusOK || seen != 10_000 {
		t.Fatalf("at limit: %s %q seen %d", r.Status, r.Reason, seen)
	}
	r := r2Run(t, a, root, doc(10_001), Options{})
	if r.Status != StatusFailed || r.Findings != nil || calls != 1 || !strings.Contains(r.Reason, "too many warning, note and none notifications") {
		t.Fatalf("past limit: %s %q calls %d", r.Status, r.Reason, calls)
	}
}

// slowFirst sleeps on the first line, past waitDelay, and rejects BAD.
func slowFirst(d time.Duration) func(string) error {
	first := true
	return func(line string) error {
		if first {
			first = false
			time.Sleep(d)
		}
		if strings.Contains(line, "BAD") {
			return errors.New("matched BAD")
		}
		return nil
	}
}

func TestR4StderrCutFailsRun(t *testing.T) {
	const reason = "engine stderr was not read to the end"
	bodies := []struct {
		name, body string
		check      func() func(string) error
	}{
		{"slow checker", "echo first >&2\nsleep 0.5\necho BAD >&2\n", func() func(string) error { return slowFirst(waitDelay + 2*time.Second) }},
		{"held by child", "(sleep 7; echo BAD >&2) &\n", func() func(string) error { return slowFirst(0) }},
	}
	for _, tc := range bodies {
		for _, code := range []string{"0", "3"} {
			t.Run(tc.name+" exit "+code, func(t *testing.T) {
				root := t.TempDir()
				r2Write(t, filepath.Join(root, "f.txt"))
				body := tc.body + emit(oneSARIF) + "\nexit " + code
				r := Run(context.Background(), r4Hook{stderr: tc.check()}, script(t, body), root, Options{})
				if r.Status != StatusFailed || r.Findings != nil || r.Reason != reason {
					t.Fatalf("%s %q findings %d", r.Status, r.Reason, len(r.Findings))
				}
			})
		}
	}
}

// A time limit that passes while stderr is still being read must not turn a
// cut copy into success.
func TestR4StderrCutPastTimeLimit(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	body := "echo first >&2\n" + emit(oneSARIF)
	r := Run(context.Background(), r4Hook{stderr: slowFirst(waitDelay + 2*time.Second)}, script(t, body), root, Options{Timeout: 2 * time.Second})
	if r.Status != StatusTimeout || r.Findings != nil {
		t.Fatalf("%s %q findings %d", r.Status, r.Reason, len(r.Findings))
	}
}

func TestR4StderrReadErrorIsCut(t *testing.T) {
	for _, tc := range []struct {
		r    io.Reader
		want bool
	}{
		{strings.NewReader("a\n"), false},
		{iotest.ErrReader(errors.New("broken")), true},
	} {
		var killed bool
		cut := drain(copyStream(io.Discard, tc.r), io.NopCloser(nil), time.Minute, func() { killed = true })
		if cut != tc.want || !killed {
			t.Errorf("cut %v want %v, killed %v", cut, tc.want, killed)
		}
	}
}
