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
	want := DefaultFix()
	want.Classes, want.MaxFiles, want.MaxLines = []string{"ruff"}, 3, 40
	want.TestCommand, want.TestTimeout = []string{"go", "test", "./..."}, 90*time.Second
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

func TestFixLLMDefaultsDisabled(t *testing.T) {
	c, err := Parse([]byte("version: 1\n"))
	if err != nil || c.Fix.LLM.Enabled || c.Fix.LLM.APIKeyEnv != "GATELO_LLM_API_KEY" || c.Fix.LLM.APIStyle != "azure" {
		t.Fatalf("%v %+v", err, c.Fix.LLM)
	}
}

func TestFixLLMValid(t *testing.T) {
	c, err := Parse([]byte(`
version: 1
fix:
  classes: [ruff, llm]
  llm:
    enabled: true
    endpoint: https://Res.openai.azure.com/
    deployment: gpt-4o
    max_requests_per_run: 3
    max_prompt_tokens: 1000
    max_completion_tokens: 500
    timeout: 20s
`))
	if err != nil {
		t.Fatal(err)
	}
	l := c.Fix.LLM
	if !l.Enabled || l.Endpoint != "https://res.openai.azure.com" || l.Deployment != "gpt-4o" || l.APIKeyEnv != "GATELO_LLM_API_KEY" ||
		l.MaxRequests != 3 || l.MaxPromptTokens != 1000 || l.MaxCompletionTokens != 500 || l.Timeout != 20*time.Second {
		t.Fatalf("%+v", l)
	}
}

func TestFixLLMInvalid(t *testing.T) {
	for name, body := range map[string]string{
		"http endpoint":       "enabled: true\n    endpoint: http://x.example.com\n    deployment: d",
		"endpoint creds":      "endpoint: https://u:p@x.example.com",
		"endpoint path":       "endpoint: https://x.example.com/v1",
		"endpoint query":      "endpoint: https://x.example.com?a=b",
		"enabled no endpoint": "enabled: true\n    deployment: d",
		"enabled no model":    "enabled: true\n    endpoint: https://x.example.com",
		"bad style":           "api_style: other",
		"key in file":         "api_key: abc",
		"other key env":       "api_key_env: SYSTEM_ACCESSTOKEN",
		"zero requests":       "max_requests_per_run: 0",
		"huge tokens":         "max_prompt_tokens: 99999999",
		"bad timeout":         "timeout: forever",
		"deployment slash":    "deployment: \"a b\"",
	} {
		if _, err := Parse([]byte("version: 1\nfix:\n  llm:\n    " + body + "\n")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
