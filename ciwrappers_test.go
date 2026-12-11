package gatelo

// Tests of the CI wrappers. Their bash steps are run as written, against a fake
// gatelo that records how it was called.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// fakeGatelo logs each call. A scan writes its --result file (the last one
// wins, as with the real flag parser) and exits with $FAKE_SCAN.
const fakeGatelo = `#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case "$1" in
scan)
  result=
  while [ $# -gt 0 ]; do [ "$1" = --result ] && result="$2"; shift; done
  [ -n "$result" ] && [ -z "${FAKE_NO_RESULT:-}" ] && echo '{}' > "$result"
  exit "${FAKE_SCAN:-0}" ;;
decorate)
  echo "token=${GITHUB_TOKEN:-}${SYSTEM_ACCESSTOKEN:-}" >> "$CALLS"
  exit "${FAKE_DECORATE:-0}" ;;
esac
`

type ciStep struct {
	Name        string            `yaml:"name"`
	DisplayName string            `yaml:"displayName"`
	If          string            `yaml:"if"`
	Condition   string            `yaml:"condition"`
	Run         string            `yaml:"run"`
	Bash        string            `yaml:"bash"`
	Env         map[string]string `yaml:"env"`
}

// runBash runs a step script with only the given environment and PATH.
func runBash(t *testing.T, script string, env map[string]string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// installFake puts the fake gatelo in <temp>/gatelo-bin, where both wrappers
// install the real one.
func installFake(t *testing.T) (temp, calls string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the CI wrappers support Linux and macOS runners only")
	}
	temp = t.TempDir()
	if err := os.MkdirAll(filepath.Join(temp, "gatelo-bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(temp, "gatelo-bin", "gatelo"), []byte(fakeGatelo), 0o700); err != nil {
		t.Fatal(err)
	}
	return temp, filepath.Join(temp, "calls")
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

type action struct {
	Inputs map[string]struct {
		Default string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Steps []ciStep `yaml:"steps"`
	} `yaml:"runs"`
}

func loadAction(t *testing.T) action {
	t.Helper()
	var a action
	if err := yaml.Unmarshal([]byte(readFile(t, "action.yml")), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a action) step(t *testing.T, name string) ciStep {
	t.Helper()
	for _, s := range a.Runs.Steps {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("action.yml has no step %q", name)
	return ciStep{}
}

func TestActionDecorateIsOptIn(t *testing.T) {
	a := loadAction(t)
	if got := a.Inputs["decorate"].Default; got != "false" {
		t.Errorf("decorate default = %q", got)
	}
	if got := a.Inputs["decorate-security-details"].Default; got != "count" {
		t.Errorf("decorate-security-details default = %q", got)
	}
	s := a.step(t, "Decorate")
	for _, want := range []string{
		"inputs.decorate == 'true'",
		"github.event_name == 'pull_request'",
		"github.event_name == 'pull_request_target'",
		"steps.scan.outputs.status == '0' || steps.scan.outputs.status == '1'",
	} {
		if !strings.Contains(s.If, want) {
			t.Errorf("if %q lacks %q", s.If, want)
		}
	}
	if got := s.Env["GITHUB_TOKEN"]; got != "${{ github.token }}" {
		t.Errorf("GITHUB_TOKEN = %q", got)
	}
	if strings.Contains(s.Run, "${{") {
		t.Error("an expression is substituted into the script")
	}
	for _, other := range a.Runs.Steps {
		if other.Name != "Decorate" && other.Name != "Report" && other.Env["GITHUB_TOKEN"] != "" {
			t.Errorf("step %q gets a token", other.Name)
		}
	}
}

func TestActionScanAndDecorate(t *testing.T) {
	a := loadAction(t)
	for name, c := range map[string]struct {
		decorate, args, scanExit, decorateExit string
	}{
		"off":                    {decorate: "false"},
		"on":                     {decorate: "true"},
		"on, no arguments":       {decorate: "true", scanExit: "1"},
		"result in args loses":   {decorate: "true", args: "--result elsewhere.json"},
		"decorate fails quietly": {decorate: "true", decorateExit: "3"},
	} {
		t.Run(name, func(t *testing.T) {
			temp, calls := installFake(t)
			result := filepath.Join(temp, "gatelo-result.json")
			output := filepath.Join(temp, "output")
			env := map[string]string{
				"RUNNER_TEMP": temp, "CALLS": calls, "GITHUB_STEP_SUMMARY": filepath.Join(temp, "summary"),
				"GITHUB_OUTPUT": output, "GATELO_ENGINES": "gitleaks", "GATELO_ARGS": c.args,
				"GATELO_OUT": "g.sarif", "GATELO_DECORATE": c.decorate, "FAKE_SCAN": c.scanExit,
			}
			if out, err := runBash(t, a.step(t, "Scan").Run, env); err != nil {
				t.Fatalf("scan step: %v\n%s", err, out)
			}
			want := "status=" + map[string]string{"": "0", "1": "1"}[c.scanExit]
			if got := readFile(t, output); !strings.Contains(got, want) {
				t.Errorf("output %q lacks %q", got, want)
			}
			if got := strings.Contains(readFile(t, calls), "--result "+result); got != (c.decorate == "true") {
				t.Errorf("scan wrote our --result = %v: %s", got, readFile(t, calls))
			}
			if c.decorate != "true" {
				return
			}
			out, err := runBash(t, a.step(t, "Decorate").Run, map[string]string{
				"RUNNER_TEMP": temp, "CALLS": calls, "GATELO_OUT": "g.sarif", "GATELO_SECURITY_DETAILS": "count",
				"GITHUB_TOKEN": "tkn", "FAKE_DECORATE": c.decorateExit,
			})
			if err != nil {
				t.Fatalf("decorate step: %v\n%s", err, out)
			}
			log := readFile(t, calls)
			wantCall := "decorate --platform github --sarif g.sarif --result " + result + " --security-details count\ntoken=tkn"
			if !strings.Contains(log, wantCall) {
				t.Errorf("calls %q lack %q", log, wantCall)
			}
			if warned := strings.Contains(out, "::warning::"); warned != (c.decorateExit != "") {
				t.Errorf("warned = %v: %s", warned, out)
			}
		})
	}
}

// A result left by an earlier run, or committed where it is expected, must not
// be posted when this scan writes none.
func TestActionScanDropsStaleResult(t *testing.T) {
	temp, calls := installFake(t)
	result := filepath.Join(temp, "gatelo-result.json")
	sarif := filepath.Join(temp, "g.sarif")
	for _, p := range []string{result, sarif} {
		if err := os.WriteFile(p, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runBash(t, loadAction(t).step(t, "Scan").Run, map[string]string{
		"RUNNER_TEMP": temp, "CALLS": calls, "GITHUB_STEP_SUMMARY": filepath.Join(temp, "summary"),
		"GITHUB_OUTPUT": filepath.Join(temp, "output"), "GATELO_ENGINES": "gitleaks", "GATELO_ARGS": "",
		"GATELO_OUT": sarif, "GATELO_DECORATE": "true", "FAKE_NO_RESULT": "1", "FAKE_SCAN": "2",
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, p := range []string{result, sarif} {
		if got := readFile(t, p); got != "" {
			t.Errorf("stale %s kept: %q", filepath.Base(p), got)
		}
	}
}
