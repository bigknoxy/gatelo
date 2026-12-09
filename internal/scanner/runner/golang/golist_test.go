package golang

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckGoList(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		name, data string
		analysed   []string
		want       string
	}{
		{"happy", `{"Dir":` + jsonString(root) + `,"GoFiles":["a.go"]}`, []string{"a.go"}, ""},
		{"mismatch", `{"Dir":` + jsonString(root) + `,"GoFiles":["other.go"]}`, []string{"a.go"}, "not listed"},
		{"package error", `{"Dir":` + jsonString(root) + `,"GoFiles":["a.go"],"Error":{"Err":"bad package"}}`, []string{"a.go"}, "bad package"},
		{"bad json", `{`, []string{"a.go"}, "go list output"},
		{"test files", `{"Dir":` + jsonString(root) + `,"GoFiles":["a.go"],"TestGoFiles":["a_test.go"],"XTestGoFiles":["x_test.go"]}`, []string{"a.go", "a_test.go", "x_test.go"}, ""},
		{"cgo files", `{"Dir":` + jsonString(root) + `,"CgoFiles":["a.go"]}`, []string{"a.go"}, ""},
		{"nested package", `{"Dir":` + jsonString(filepath.Join(root, "pkg")) + `,"GoFiles":["a.go"]}`, []string{"pkg/a.go"}, ""},
		{"empty output", "", []string{"a.go"}, "did not load inventory package"},
		{"ignored build tag", `{"Dir":` + jsonString(root) + `,"GoFiles":["a.go"],"IgnoredGoFiles":["tagged.go"]}`, []string{"a.go"}, ""},
		{"analysed ignored file", `{"Dir":` + jsonString(root) + `,"GoFiles":["a.go"],"IgnoredGoFiles":["tagged.go"]}`, []string{"tagged.go"}, "not listed"},
		{"dependency error", `{"Dir":` + jsonString(root) + `,"GoFiles":["a.go"],"DepsErrors":[{"Err":"missing dependency"}]}`, []string{"a.go"}, "missing dependency"},
		{"missing package", `{"Dir":` + jsonString(root) + `}`, []string{"sub/a.go"}, "did not load inventory package"},
		{"missing directory", `{"GoFiles":["a.go"]}`, []string{"a.go"}, "no directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkGoList(strings.NewReader(tc.data), root, tc.analysed)
			if tc.want == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestGoListRunnerIncludesStderr(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("shell script")
	}
	exe := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho useful diagnostic >&2\nexit 7\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := goListRunner(context.Background(), t.TempDir(), exe, nil)
	if err == nil || !strings.Contains(err.Error(), "useful diagnostic") {
		t.Fatalf("got %v, want stderr diagnostic", err)
	}
}

func TestGoListRunnerUsesContext(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("shell script")
	}
	exe := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nsleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := goListRunner(ctx, t.TempDir(), exe, nil)
	if err == nil || !strings.Contains(err.Error(), "signal: killed") && !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("got %v, want context cancellation", err)
	}
}

func TestGoListRunnerCapsStdout(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("shell script")
	}
	exe := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nhead -c 33554433 /dev/zero\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := goListRunner(context.Background(), t.TempDir(), exe, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("got %v, want output size error", err)
	}
}

func TestCheckGoListStripsControlCharacters(t *testing.T) {
	root := t.TempDir()
	data := `{"Dir":` + jsonString(root) + `,"GoFiles":["a.go"],"Error":{"Err":"bad\u001b]52;c;x\u0007pkg"}}`
	err := checkGoList(strings.NewReader(data), root, []string{"a.go"})
	if err == nil {
		t.Fatal("want error")
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Fatalf("control characters leaked: %q", err.Error())
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
