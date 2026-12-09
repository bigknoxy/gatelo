package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// convFake is fake with an OutputConverter. The engine writes rawJSON to its
// output file; the converter is conv.
type convFake struct {
	fake
	conv func(raw []byte, root string) ([]byte, error)
}

func (c convFake) Convert(raw []byte, root string) ([]byte, error) { return c.conv(raw, root) }

const rawJSON = `{"not":"sarif"}`

func TestConverterOutputIsParsed(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exe := script(t, "printf '%s' '"+rawJSON+"' > \"$1\"")
	var gotRaw []byte
	var gotRoot string
	a := convFake{conv: func(raw []byte, r string) ([]byte, error) {
		gotRaw, gotRoot = raw, r
		return []byte(oneSARIF), nil
	}}
	r := Run(context.Background(), a, exe, root, Options{})
	if r.Status != StatusOK {
		t.Fatalf("status %v reason %q", r.Status, r.Reason)
	}
	if len(r.Findings) != 1 || r.Findings[0].Location.Path != "f.txt" {
		t.Fatalf("findings %+v", r.Findings)
	}
	if string(gotRaw) != rawJSON {
		t.Errorf("converter saw %q, want the engine output %q", gotRaw, rawJSON)
	}
	want, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if gotRoot != want {
		t.Errorf("converter root %q, want %q", gotRoot, want)
	}
}

func TestConverterErrorFailsRun(t *testing.T) {
	root := t.TempDir()
	exe := script(t, "printf '%s' '"+rawJSON+"' > \"$1\"")
	a := convFake{conv: func([]byte, string) ([]byte, error) {
		return nil, errors.New("bad json")
	}}
	r := Run(context.Background(), a, exe, root, Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("status %v findings %v", r.Status, r.Findings)
	}
	if r.Reason == "" || !strings.Contains(r.Reason, "convert") || !strings.Contains(r.Reason, "bad json") {
		t.Errorf("reason %q", r.Reason)
	}
}

func TestConverterEmptyOutputFailsRun(t *testing.T) {
	root := t.TempDir()
	exe := script(t, "printf '%s' '"+rawJSON+"' > \"$1\"")
	a := convFake{conv: func([]byte, string) ([]byte, error) { return nil, nil }}
	r := Run(context.Background(), a, exe, root, Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("status %v findings %v reason %q", r.Status, r.Findings, r.Reason)
	}
}

func TestConverterInvalidSARIFFailsRun(t *testing.T) {
	root := t.TempDir()
	exe := script(t, "printf '%s' '"+rawJSON+"' > \"$1\"")
	a := convFake{conv: func([]byte, string) ([]byte, error) { return []byte(`{"version":"2.1.0","runs":[]}`), nil }}
	r := Run(context.Background(), a, exe, root, Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("status %v findings %v reason %q", r.Status, r.Findings, r.Reason)
	}
}

func TestConverterNotCalledWhenEngineFails(t *testing.T) {
	root := t.TempDir()
	exe := script(t, "printf '%s' '"+rawJSON+"' > \"$1\"\nexit 1")
	called := false
	a := convFake{conv: func([]byte, string) ([]byte, error) {
		called = true
		return []byte(oneSARIF), nil
	}}
	r := Run(context.Background(), a, exe, root, Options{})
	if r.Status != StatusFailed || called {
		t.Fatalf("status %v converter called %v", r.Status, called)
	}
}
