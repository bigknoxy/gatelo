package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestFixDefaults(t *testing.T) {
	want := DefaultFix()
	if want.MaxFiles != 20 || want.MaxLines != 500 || want.TestTimeout != 10*time.Minute || len(want.TestCommand) != 0 {
		t.Fatalf("%+v", want)
	}
	for _, src := range []string{"version: 1\n", "version: 1\nfix: {}\n"} {
		c, err := Parse([]byte(src))
		if err != nil || !reflect.DeepEqual(c.Fix, want) {
			t.Errorf("%q: %v %+v", src, err, c)
		}
	}
	if !reflect.DeepEqual(Default().Fix, want) {
		t.Error("Default().Fix")
	}
}

func TestFixValid(t *testing.T) {
	c, err := Parse([]byte(`
version: 1
fix:
  classes: [ruff]
  max_files: 3
  max_lines: 40
  test_command: ["go", "test", "./..."]
  test_timeout: 90s
`))
	if err != nil {
		t.Fatal(err)
	}
	want := Fix{Classes: []string{"ruff"}, MaxFiles: 3, MaxLines: 40, TestCommand: []string{"go", "test", "./..."}, TestTimeout: 90 * time.Second}
	if !reflect.DeepEqual(c.Fix, want) {
		t.Fatalf("%+v", c.Fix)
	}
}

func TestFixInvalid(t *testing.T) {
	cases := map[string]string{
		"fix.classes":      "classes: [nope]",
		"duplicate":        "classes: [ruff, ruff]",
		"fix.max_files":    "max_files: 0",
		"fix.max_lines":    "max_lines: 100000",
		"fix.test_timeout": "test_timeout: soon",
		"timeout zero":     "test_timeout: 0s",
		"fix.test_command": "test_command: [\"\"]",
		"unknown":          "shell: true",
		"string command":   "test_command: make test",
	}
	for name, body := range cases {
		if _, err := Parse([]byte("version: 1\nfix:\n  " + body + "\n")); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(name, " ") && name != "unknown" && !strings.Contains(err.Error(), name) && name != "duplicate" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
