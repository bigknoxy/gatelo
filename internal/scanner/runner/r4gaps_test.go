//go:build !windows

// These tests pin the R4 findings 3, 4 and 6 (M2, M6): Validate runs before
// severity mapping, the stderr checker's reason is sanitised, a Validator's
// warnings survive a Validator error, and a checker error wins over a timeout.
package runner

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gatelo/internal/scanner/model"
)

// r4GapAdapter is a test adapter that can combine every R4 hook. A nil func
// means that hook does nothing; a non-zero mapTo makes SeverityMapper report it.
type r4GapAdapter struct {
	fake
	validate func(Validation) ([]string, error)
	stderr   func(string) error
	mapTo    model.Severity
}

func (a r4GapAdapter) Validate(v Validation) ([]string, error) {
	if a.validate == nil {
		return nil, nil
	}
	return a.validate(v)
}

func (a r4GapAdapter) CheckStderrLine(line string) error {
	if a.stderr == nil {
		return nil
	}
	return a.stderr(line)
}

func (a r4GapAdapter) Severity(model.Finding) model.Severity { return a.mapTo }

// T1 (finding 3): the findings handed to Validate still carry the parsed
// severity, not the mapped one. The mapper runs after Validate, so it must not
// change what the validator saw.
func TestR4GapsT1ValidateSeesParsedSeverity(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	// Level "error" parses to SeverityMajor; the mapper remaps to SeverityInfo.
	doc := r2Doc("", strings.Replace(r2Result("f.txt"), `"ruleId":"R"`, `"level":"error","ruleId":"R"`, 1))
	var seen model.Severity
	a := r4GapAdapter{
		mapTo: model.SeverityInfo,
		validate: func(v Validation) ([]string, error) {
			if len(v.Findings) > 0 {
				seen = v.Findings[0].Severity
			}
			return nil, nil
		},
	}
	r := r2Run(t, a, root, doc, Options{})
	if r.Status != StatusOK {
		t.Fatalf("%+v", r)
	}
	// The validator saw the parsed severity, not the mapped one.
	if seen != model.SeverityMajor {
		t.Fatalf("validator saw severity %q, want parsed %q (not mapped %q)", seen, model.SeverityMajor, model.SeverityInfo)
	}
	// The mapping still happened on the returned findings.
	if len(r.Findings) != 1 || r.Findings[0].Severity != model.SeverityInfo {
		t.Fatalf("result severity not mapped: %+v", r.Findings)
	}
}

// T2 (finding 4): a checker error that carries control characters is sanitised
// out of the reason.
func TestR4GapsT2StderrReasonSanitised(t *testing.T) {
	check := func(line string) error {
		if strings.Contains(line, "BAD") {
			return errors.New("bad\x1b[2J\nsecond line")
		}
		return nil
	}
	body := "echo BAD >&2\n" + emit(emptySARIF)
	r := Run(context.Background(), r4GapAdapter{stderr: check}, script(t, body), t.TempDir(), Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("%+v", r)
	}
	if !strings.HasPrefix(r.Reason, "engine stderr: ") {
		t.Fatalf("reason %q", r.Reason)
	}
	if strings.ContainsRune(r.Reason, 0x1b) {
		t.Fatalf("reason %q still holds an ESC byte", r.Reason)
	}
	if strings.ContainsRune(r.Reason, '\n') {
		t.Fatalf("reason %q still holds a newline", r.Reason)
	}
	// The text survived, only the control characters were stripped.
	if !strings.Contains(r.Reason, "bad") || !strings.Contains(r.Reason, "second line") {
		t.Fatalf("reason %q lost text", r.Reason)
	}
}

// T3 (M2): a Validator that returns warnings and an error keeps its warnings in
// the failed result.
func TestR4GapsT3ValidatorWarningsKeptOnError(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	a := r4GapAdapter{validate: func(Validation) ([]string, error) {
		return []string{"keep-me"}, errors.New("boom")
	}}
	r := r2Run(t, a, root, r2Doc("", r2Result("f.txt")), Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("%+v", r)
	}
	if !slices.Contains(r.Warnings, "keep-me") {
		t.Fatalf("warnings on error: %q", r.Warnings)
	}
}

// T4 (M6): a matching checker error wins over a timeout, so the run fails.
func TestR4GapsT4CheckerWinsOverTimeout(t *testing.T) {
	var matched bool
	check := func(line string) error {
		if strings.Contains(line, "BAD") {
			matched = true
			return errors.New("matched BAD")
		}
		return nil
	}
	// The matching line is written first, then the engine blocks past the timeout.
	body := "echo BAD >&2\nsleep 30\n" + emit(emptySARIF)
	r := Run(context.Background(), r4GapAdapter{stderr: check}, script(t, body), t.TempDir(), Options{Timeout: time.Second})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("%+v", r)
	}
	if !matched {
		t.Fatalf("checker never saw its matching line")
	}
	if !strings.HasPrefix(r.Reason, "engine stderr: ") || !strings.Contains(r.Reason, "matched BAD") {
		t.Fatalf("reason %q", r.Reason)
	}
}
