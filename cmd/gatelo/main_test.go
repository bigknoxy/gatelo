package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("code=%d", code)
	}
	for _, want := range []string{"dev", "commit:", "built:"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q: %s", want, out.String())
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"bogus"}, &out, &errb); code == 0 {
		t.Fatal("expected non-zero")
	}
	if !strings.Contains(errb.String(), "Usage:") {
		t.Errorf("no usage: %s", errb.String())
	}
	if code := run(nil, &out, &errb); code == 0 {
		t.Fatal("expected non-zero for no args")
	}
}

func TestReportDispatched(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"report"}, &out, &errb); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(errb.String(), "gatelo report: --sarif is required") {
		t.Errorf("report not dispatched: %s", errb.String())
	}
	out.Reset()
	run([]string{"help"}, &out, &errb)
	if !strings.Contains(out.String(), "report") {
		t.Errorf("help lacks report: %s", out.String())
	}
}

func TestFixDispatched(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"fix"}, &out, &errb); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(errb.String(), "gatelo fix") {
		t.Errorf("fix not dispatched: %s", errb.String())
	}
	out.Reset()
	run([]string{"help"}, &out, &errb)
	if !strings.Contains(out.String(), "fix") {
		t.Errorf("help lacks fix: %s", out.String())
	}
}

func TestDecorateDispatched(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"decorate"}, &out, &errb); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(errb.String(), "gatelo decorate: --sarif is required") {
		t.Errorf("decorate not dispatched: %s", errb.String())
	}
}
