package scancmd

import (
	"bytes"
	"strings"
	"testing"
)

func crit3fixDoc(invocation, results string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"invocations":[` + invocation + `],"results":[` + results + `]}]}`
}

const crit3fixOK = `{"executionSuccessful":true}`

func TestCrit3FixFailedInvocationFailsClosed(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "failed.sarif", crit3fixDoc(`{"executionSuccessful":false}`, ""))
	args := []string{"--local", "--root", root, "--sarif", "failed.sarif"}

	var out, stderr bytes.Buffer
	code := Run(args, &out, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "--allow-skipped-sarif") {
		t.Fatalf("code=%d want non-zero, stderr=%q", code, stderr.String())
	}

	stderr.Reset()
	if code := Run(append(args, "--allow-skipped-sarif"), &out, &stderr); code != 0 {
		t.Fatalf("allowed: code=%d stderr=%q", code, stderr.String())
	}
}

func TestCrit3FixErrorNotificationFails(t *testing.T) {
	root, _ := testRepo(t)
	inv := `{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error","message":{"text":"boom\u0007 failed"}}]}`
	write(t, root, "notify.sarif", crit3fixDoc(inv, ""))
	var out, stderr bytes.Buffer
	code := Run([]string{"--local", "--root", root, "--sarif", "notify.sarif"}, &out, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "--allow-skipped-sarif") || !strings.Contains(stderr.String(), "1 error notification(s), first: boom failed") {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}

func TestCrit3FixWarningNotificationDoesNotFail(t *testing.T) {
	root, _ := testRepo(t)
	inv := `{"executionSuccessful":true,"toolConfigurationNotifications":[{"level":"warning","message":{"text":"careful"}},{"level":"note","message":{"text":"fyi"}},{"level":"none","message":{"text":"nothing"}}]}`
	write(t, root, "warn.sarif", crit3fixDoc(inv, ""))
	var out, stderr bytes.Buffer
	if code := Run([]string{"--local", "--root", root, "--sarif", "warn.sarif"}, &out, &stderr); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}

// An error-level notification whose location is outside the root fails the
// import even with --allow-skipped-sarif: the parser rejects the path, and
// that parse error is fatal.
func TestCrit3FixErrorNotificationOutsideRootFailsClosed(t *testing.T) {
	root, _ := testRepo(t)
	inv := `{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error","message":{"text":"outside"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"../outside.go"}}}]}]}`
	write(t, root, "outside.sarif", crit3fixDoc(inv, ""))
	args := []string{"--local", "--root", root, "--sarif", "outside.sarif"}
	for _, extra := range [][]string{nil, {"--allow-skipped-sarif"}} {
		var out, stderr bytes.Buffer
		code := Run(append(args, extra...), &out, &stderr)
		if code == 0 || !strings.Contains(stderr.String(), "escapes the repo root") {
			t.Fatalf("args=%v code=%d stderr=%q", extra, code, stderr.String())
		}
	}
}

func TestCrit3FixSuccessfulInvocationUnaffected(t *testing.T) {
	root, _ := testRepo(t)
	write(t, root, "ok.sarif", crit3fixDoc(crit3fixOK, ""))
	var out, stderr bytes.Buffer
	if code := Run([]string{"--local", "--root", root, "--sarif", "ok.sarif"}, &out, &stderr); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}

func TestCrit3FixFormatCharactersStripped(t *testing.T) {
	root, _ := testRepo(t)
	inv := `{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error","message":{"text":"alpha\u202ebeta\u2066gamma\u2069 x"}}]}`
	write(t, root, "format.sarif", crit3fixDoc(inv, ""))
	var out, stderr bytes.Buffer
	code := Run([]string{"--local", "--root", root, "--sarif", "format.sarif"}, &out, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "first: alphabetagammax") {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}

func TestCrit3FixConfigurationErrorNotificationFails(t *testing.T) {
	root, _ := testRepo(t)
	inv := `{"executionSuccessful":true,"toolConfigurationNotifications":[{"level":"error","message":{"text":"bad config"}}]}`
	write(t, root, "config.sarif", crit3fixDoc(inv, ""))
	var out, stderr bytes.Buffer
	code := Run([]string{"--local", "--root", root, "--sarif", "config.sarif"}, &out, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "1 error notification(s), first: bad config") {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}
