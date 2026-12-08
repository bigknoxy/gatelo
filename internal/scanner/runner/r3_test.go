package runner

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func r3Note(level, message string, paths ...string) string {
	n := map[string]any{"message": map[string]string{"text": message}}
	if level != "" {
		n["level"] = level
	}
	var locations []any
	for _, p := range paths {
		locations = append(locations, map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": p}}})
	}
	if len(locations) > 0 {
		n["locations"] = locations
	}
	b, _ := json.Marshal(n)
	return string(b)
}
func r3Invocation(field, note, success string) string {
	var fields []string
	if field != "" {
		fields = append(fields, fmt.Sprintf("%q:[%s]", field, note))
	}
	if success != "" {
		fields = append(fields, `"executionSuccessful":`+success)
	}
	return "{" + strings.Join(fields, ",") + "}"
}
func TestR3Notifications(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	baseline := r2Run(t, fake{}, root, r2Doc("", r2Result("f.txt")), Options{})
	if baseline.Status != StatusOK || len(baseline.Findings) != 1 {
		t.Fatal(baseline)
	}
	for _, field := range []string{"toolExecutionNotifications", "toolConfigurationNotifications"} {
		for _, level := range []string{"error", "warning", "note", "none", "", "Error", "ERROR"} {
			name := level
			if level == "" {
				name = "omitted_level_key"
			}
			t.Run(field+"/"+name, func(t *testing.T) {
				r := r2Run(t, fake{}, root, r2Doc(r3Invocation(field, r3Note(level, "first"), "true"), r2Result("f.txt")), Options{})
				if level == "error" || level == "Error" || level == "ERROR" {
					if r.Status != StatusFailed || r.Findings != nil {
						t.Fatalf("%+v", r)
					}
					if level == "error" && !strings.Contains(r.Reason, "first") {
						t.Fatal(r.Reason)
					}
					if level != "error" && !strings.Contains(r.Reason, "level") {
						t.Fatal(r.Reason)
					}
				} else if r.Status != StatusOK || !reflect.DeepEqual(r.Findings, baseline.Findings) {
					t.Fatalf("%+v", r)
				}
			})
		}
	}
}
func TestR3ExecutionFailed(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	for _, tc := range []struct {
		name, inv string
		failed    bool
	}{
		{"false", r3Invocation("", "", "false"), true},
		{"true_error", r3Invocation("toolExecutionNotifications", r3Note("error", "bad"), "true"), true},
		{"absent", r3Invocation("", "", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := r2Run(t, fake{}, root, r2Doc(tc.inv, r2Result("f.txt")), Options{})
			if tc.failed {
				if r.Status != StatusFailed || r.Findings != nil {
					t.Fatal(r)
				}
				if tc.name == "false" && !strings.Contains(r.Reason, "unsuccessful") {
					t.Fatal(r.Reason)
				}
			} else if r.Status != StatusOK || len(r.Findings) != 1 {
				t.Fatal(r)
			}
		})
	}
}
func TestR3Reason(t *testing.T) {
	root := t.TempDir()
	var paths []string
	for i := 0; i < 7; i++ {
		p := fmt.Sprintf("path%d.txt", i)
		paths = append(paths, p)
		r2Write(t, filepath.Join(root, p))
	}
	note := r3Note("error", "first message", append(paths, paths[0])...)
	note2 := r3Note("error", "second message", paths[0])
	r := r2Run(t, fake{}, root, r2Doc(r3Invocation("toolExecutionNotifications", note+","+note2, "false")), Options{})
	for _, want := range []string{"unsuccessful", "2 error", "first message", "path0.txt", "path4.txt", "and 2 more"} {
		if !strings.Contains(r.Reason, want) {
			t.Fatalf("missing %q: %s", want, r.Reason)
		}
	}
	if !strings.Contains(r.Reason, "paths: path0.txt, path1.txt, path2.txt, path3.txt, path4.txt and 2 more") {
		t.Fatal(r.Reason)
	}
	for _, absent := range []string{"second message", "path5.txt", "path6.txt"} {
		if strings.Contains(r.Reason, absent) {
			t.Fatal(r.Reason)
		}
	}
	long := "start\n\x1b" + strings.Repeat("x", 5000)
	r = r2Run(t, fake{}, root, r2Doc(r3Invocation("toolExecutionNotifications", r3Note("error", long), "")), Options{})
	if r.Status != StatusFailed || strings.ContainsAny(r.Reason, "\n\x1b") || strings.Count(r.Reason, "x") > 200 {
		t.Fatal(r.Reason)
	}
}

func TestR3NotificationEdgeCases(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	for _, level := range []string{"warning", "error"} {
		t.Run(level+"_missing_path", func(t *testing.T) {
			r := r2Run(t, fake{}, root, r2Doc(r3Invocation("toolExecutionNotifications", r3Note(level, "msg", "missing.txt"), ""), r2Result("f.txt")), Options{})
			if level == "warning" {
				if r.Status != StatusOK || len(r.Findings) != 1 {
					t.Fatal(r)
				}
			} else if r.Status != StatusFailed || !strings.Contains(r.Reason, "finding path") || !strings.Contains(r.Reason, "missing.txt") {
				t.Fatal(r)
			}
		})
	}
	for _, tc := range []struct{ name, note, want string }{
		{"explicit_empty_level", `{"level":"","message":{"text":"x"}}`, "level"},
		{"no_message", `{"level":"error"}`, "SARIF output: 1 error notification(s)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := r2Run(t, fake{}, root, r2Doc(r3Invocation("toolExecutionNotifications", tc.note, "")), Options{})
			if r.Status != StatusFailed || !strings.Contains(r.Reason, tc.want) || (tc.name == "no_message" && r.Reason != tc.want) {
				t.Fatal(r)
			}
		})
	}
	bidiPath := "a\u202eb.txt"
	r2Write(t, filepath.Join(root, bidiPath))
	r := r2Run(t, fake{}, root, r2Doc(r3Invocation("toolExecutionNotifications", r3Note("error", "hi\u202ethere", bidiPath), "")), Options{})
	if r.Status != StatusFailed || strings.ContainsRune(r.Reason, '\u202e') || !strings.Contains(r.Reason, "first: hithere; paths: ab.txt") {
		t.Fatal(r.Reason)
	}
	message := strings.Repeat("界", 210)
	r = r2Run(t, fake{}, root, r2Doc(r3Invocation("toolExecutionNotifications", r3Note("error", message), "")), Options{})
	if want := "SARIF output: 1 error notification(s), first: " + strings.Repeat("界", 200); r.Reason != want {
		t.Fatalf("got %q, want %q", r.Reason, want)
	}
}

func TestR3ReasonTextStripsEveryBidiControl(t *testing.T) {
	// Bidi controls, line and paragraph separators, zero-width and other
	// format characters, tag characters and variation selectors.
	controls := []rune{0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
		0x2028, 0x2029, 0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x00ad, 0xe0001, 0xe0020, 0xe007f, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef, 0x180b}
	for _, c := range controls {
		if got := reasonText("a" + string(c) + "b"); got != "ab" {
			t.Errorf("U+%04X: got %q, want %q", c, got, "ab")
		}
	}
	// Neighbouring code points are ordinary text and must be kept.
	for _, c := range []rune{0x061b, 0x2010, 0x2027, 0x202f, 0x2070, 0xfdff, 0xfe10, 0xfefe, 0x00e9, 0x4e2d, 0x1f600} {
		want := "a" + string(c) + "b"
		if got := reasonText(want); got != want {
			t.Errorf("U+%04X: got %q, want it kept", c, got)
		}
	}
}
