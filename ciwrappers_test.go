package gatelo

// Tests of the CI wrappers. Their bash steps are run as written, against a fake
// gatelo that records how it was called.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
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
  [ -n "${FAKE_SCAN_OUTPUT:-}" ] && { echo "$FAKE_SCAN_OUTPUT"; echo "$FAKE_SCAN_OUTPUT" >&2; }
  result=
  while [ $# -gt 0 ]; do [ "$1" = --result ] && result="$2"; shift; done
  [ -n "$result" ] && [ -z "${FAKE_NO_RESULT:-}" ] && echo '{}' > "$result"
  exit "${FAKE_SCAN:-0}" ;;
decorate)
  [ -n "${FAKE_OUTPUT:-}" ] && { echo "$FAKE_OUTPUT"; echo "$FAKE_OUTPUT" >&2; }
  echo "token=${GITHUB_TOKEN:-}${SYSTEM_ACCESSTOKEN:-}" >> "$CALLS"
  echo "cwd=$(pwd -P)" >> "$CALLS"
  exit "${FAKE_DECORATE:-0}" ;;
report)
  [ -n "${FAKE_OUTPUT:-}" ] && { echo "$FAKE_OUTPUT"; echo "$FAKE_OUTPUT" >&2; }
  exit "${FAKE_REPORT:-0}" ;;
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
	Target      struct {
		Commands          string `yaml:"commands"`
		SettableVariables any    `yaml:"settableVariables"`
	} `yaml:"target"`
}

// runBash runs a step script with only the given environment and PATH.
func runBash(t *testing.T, script string, env map[string]string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script)
	cmd.Dir = t.TempDir() // relative paths a script writes stay out of the source tree
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// prCheckout makes a repository checked out at a pull request build's merge
// commit and returns it with the commit ids of both parents and of the merge.
func prCheckout(t *testing.T) (dir, base, head, merge string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	dir = t.TempDir()
	out, err := runBash(t, `cd "$REPO"
git init -q
commit() { git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m "$1"; }
commit root
git checkout -q -b pr
commit head
git checkout -q -b target HEAD~1
commit base
git -c user.name=t -c user.email=t@example.invalid merge -q --no-ff -m merge pr
git rev-parse HEAD~1 pr HEAD`, map[string]string{
		"REPO": dir, "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_SYSTEM": os.DevNull})
	ids := strings.Fields(out)
	if err != nil || len(ids) != 3 {
		t.Fatalf("%v\n%s", err, out)
	}
	return dir, ids[0], ids[1], ids[2]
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
		"github.event.pull_request.head.repo.full_name == github.repository",
		"steps.scan.outputs.status == '0' || steps.scan.outputs.status == '1'",
	} {
		if !strings.Contains(s.If, want) {
			t.Errorf("if %q lacks %q", s.If, want)
		}
	}
	if strings.Contains(s.If, "pull_request_target") {
		t.Errorf("decorate runs on pull_request_target: %q", s.If)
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
			repo, _, head, merge := prCheckout(t) // checked out at the merge commit
			out, err := runBash(t, `cd "$REPO"`+"\n"+a.step(t, "Decorate").Run, map[string]string{
				"REPO": repo, "GATELO_ROOT": repo, "GATELO_HEAD_SHA": head, "GITHUB_SHA": merge,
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

// pull_request_target runs with a write token against the base branch, so the
// action refuses to decorate there instead of scanning the wrong code.
func TestActionRefusesDecorateOnPullRequestTarget(t *testing.T) {
	for decorate, refused := range map[string]bool{"true": true, "false": false} {
		t.Run(decorate, func(t *testing.T) {
			temp, calls := installFake(t)
			out, err := runBash(t, loadAction(t).step(t, "Scan").Run, map[string]string{
				"RUNNER_TEMP": temp, "CALLS": calls, "GITHUB_STEP_SUMMARY": filepath.Join(temp, "summary"),
				"GITHUB_OUTPUT": filepath.Join(temp, "output"), "GITHUB_EVENT_NAME": "pull_request_target",
				"GATELO_ENGINES": "gitleaks", "GATELO_ARGS": "", "GATELO_OUT": "g.sarif", "GATELO_DECORATE": decorate,
			})
			if (err != nil) != refused {
				t.Fatalf("err = %v\n%s", err, out)
			}
			if got := strings.Contains(out, "::error::") && strings.Contains(out, "pull_request_target"); got != refused {
				t.Errorf("error message = %v: %s", got, out)
			}
			if ran := readFile(t, calls) != ""; ran == refused {
				t.Errorf("gatelo ran = %v", ran)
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

const adoTemplate = "deploy/azure-pipelines/gatelo-scan.yml"

type adoParameter struct {
	Name    string   `yaml:"name"`
	Default any      `yaml:"default"`
	Values  []string `yaml:"values"`
}

// loadTemplate returns the parameters and the bash steps by display name, with
// the steps under an "if" expression keyed by that expression.
func loadTemplate(t *testing.T) (map[string]adoParameter, map[string]ciStep, map[string]string) {
	t.Helper()
	var doc struct {
		Parameters []adoParameter `yaml:"parameters"`
		Steps      []yaml.Node    `yaml:"steps"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, adoTemplate)), &doc); err != nil {
		t.Fatal(err)
	}
	params := map[string]adoParameter{}
	for _, p := range doc.Parameters {
		params[p.Name] = p
	}
	steps, guards := map[string]ciStep{}, map[string]string{}
	for _, n := range doc.Steps {
		if len(n.Content) == 2 && strings.HasPrefix(n.Content[0].Value, "${{ if ") {
			var inner []ciStep
			if err := n.Content[1].Decode(&inner); err != nil {
				t.Fatal(err)
			}
			for _, s := range inner {
				steps[s.DisplayName], guards[s.DisplayName] = s, n.Content[0].Value
			}
			continue
		}
		var s ciStep
		if err := n.Decode(&s); err != nil {
			t.Fatal(err)
		}
		steps[s.DisplayName] = s
	}
	return params, steps, guards
}

// The agent pastes a $(Name) macro into the script before bash parses it, so a
// directory with shell characters in it would run. Scripts read the environment.
func TestTemplateScriptsHaveNoMacros(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(readFile(t, adoTemplate)), &doc); err != nil {
		t.Fatal(err)
	}
	macro := regexp.MustCompile(`\$\([A-Za-z]+\.[A-Za-z0-9_.]+\)`)
	scripts := 0
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		for i, c := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 && c.Value == "bash" {
				scripts++
				script := n.Content[i+1].Value
				if found := macro.FindAllString(script, -1); found != nil {
					t.Errorf("line %d: macros in script source: %v", c.Line, found)
				}
				// A job variable could replace the agent's own environment name and so
				// the binary that is run. A step's env mapping takes precedence.
				var step ciStep
				if err := n.Decode(&step); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"AGENT_TEMPDIRECTORY", "BUILD_ARTIFACTSTAGINGDIRECTORY"} {
					if strings.Contains(script, name) {
						t.Errorf("line %d: script reads %s", c.Line, name)
					}
				}
				for name, value := range map[string]string{
					"GATELO_TEMP":    "$(Agent.TempDirectory)",
					"GATELO_STAGING": "$(Build.ArtifactStagingDirectory)",
				} {
					if strings.Contains(script, "$"+name) && step.Env[name] != value {
						t.Errorf("line %d: env %s = %q", c.Line, name, step.Env[name])
					}
				}
			}
			walk(c)
		}
	}
	walk(&doc)
	if scripts == 0 {
		t.Fatal("no scripts found")
	}
}

func TestTemplateDecorateIsOptIn(t *testing.T) {
	params, steps, guards := loadTemplate(t)
	if got := params["decorate"].Default; got != false {
		t.Errorf("decorate default = %v", got)
	}
	p := params["decorateSecurityDetails"]
	if p.Default != "count" || strings.Join(p.Values, " ") != "count show" {
		t.Errorf("decorateSecurityDetails = %v %v", p.Default, p.Values)
	}
	s, ok := steps["gatelo decorate"]
	if !ok {
		t.Fatal("no decorate step")
	}
	if got := guards["gatelo decorate"]; got != "${{ if eq(parameters.decorate, true) }}" {
		t.Errorf("guard = %q", got)
	}
	for _, want := range []string{"succeededOrFailed()", "eq(variables['Build.Reason'], 'PullRequest')",
		"eq(variables['GateloScanStatus'], '0')", "eq(variables['GateloScanStatus'], '1')",
		// A fork build must never have System.AccessToken mapped.
		"eq(variables['System.PullRequest.IsFork'], 'False')"} {
		if !strings.Contains(s.Condition, want) {
			t.Errorf("condition %q lacks %q", s.Condition, want)
		}
	}
	if got := s.Env["SYSTEM_ACCESSTOKEN"]; got != "$(System.AccessToken)" {
		t.Errorf("SYSTEM_ACCESSTOKEN = %q", got)
	}
	if strings.Contains(s.Bash, "${{") {
		t.Error("an expression is substituted into the script")
	}
	if got := steps["gatelo scan"].Env["GATELO_DECORATE"]; got != "${{ parameters.decorate }}" {
		t.Errorf("GATELO_DECORATE = %q", got)
	}
}

func TestTemplateScanAndDecorate(t *testing.T) {
	_, steps, _ := loadTemplate(t)
	for name, c := range map[string]struct {
		decorate, args, decorateExit string
	}{
		// Azure Pipelines renders a boolean parameter as "True" or "False".
		"off":                    {decorate: "False"},
		"on":                     {decorate: "True"},
		"decorate fails quietly": {decorate: "True", decorateExit: "3"},
	} {
		t.Run(name, func(t *testing.T) {
			temp, calls := installFake(t)
			result := filepath.Join(temp, "gatelo-result.json")
			sarif := filepath.Join(temp, "gatelo", "gatelo.sarif")
			env := map[string]string{
				"CALLS": calls, "GATELO_ENGINES": "gitleaks", "GATELO_ROOT": temp, "GATELO_BASE": "",
				"GATELO_TEMP": temp, "GATELO_STAGING": temp,
				"GATELO_ARGS": c.args, "GATELO_GATE_OUTSIDE_PR": "True", "GATELO_DECORATE": c.decorate,
				"GATELO_SECURITY_DETAILS": "count", "SYSTEM_ACCESSTOKEN": "tkn", "FAKE_DECORATE": c.decorateExit,
			}
			if out, err := runBash(t, steps["gatelo scan"].Bash, env); err != nil {
				t.Fatalf("scan step: %v\n%s", err, out)
			}
			on := c.decorate == "True"
			if got := strings.Contains(readFile(t, calls), "--result "+result); got != on {
				t.Errorf("scan wrote our --result = %v: %s", got, readFile(t, calls))
			}
			if !on {
				return
			}
			repo, _, head, merge := prCheckout(t) // checked out at the merge commit
			env["GATELO_ROOT"], env["SYSTEM_PULLREQUEST_SOURCECOMMITID"] = repo, head
			env["BUILD_SOURCEVERSION"] = merge
			out, err := runBash(t, steps["gatelo decorate"].Bash, env)
			if err != nil {
				t.Fatalf("decorate step: %v\n%s", err, out)
			}
			log := readFile(t, calls)
			want := "decorate --platform ado --sarif " + sarif + " --result " + result + " --security-details count\ntoken=tkn"
			if !strings.Contains(log, want) {
				t.Errorf("calls %q lack %q", log, want)
			}
			if warned := strings.Contains(out, "##vso[task.logissue type=warning]"); warned != (c.decorateExit != "") {
				t.Errorf("warned = %v: %s", warned, out)
			}
		})
	}
}

// A change to a CI wrapper must run the Go tests, which execute its scripts.
func TestCIRunsGoTestsForWrapperChanges(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	script := readFile(t, "scripts/ci-changes.sh")
	for _, changed := range []string{"action.yml", adoTemplate} {
		t.Run(changed, func(t *testing.T) {
			dir := t.TempDir()
			env := map[string]string{"REPO": dir, "SCRIPT": script, "CHANGED": changed,
				"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_SYSTEM": os.DevNull}
			out, err := runBash(t, `set -euo pipefail
cd "$REPO"
git init -q
mkdir -p scripts "$(dirname "$CHANGED")"
printf '%s' "$SCRIPT" > scripts/ci-changes.sh
commit() { git add -A && git -c user.name=t -c user.email=t@example.invalid commit -qm c; }
commit
base="$(git rev-parse HEAD)"
echo x > "$CHANGED"
commit
EVENT=pull_request BASE="$base" ACTOR=someone bash scripts/ci-changes.sh 2>/dev/null`, env)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if !strings.Contains(out, "go=true") {
				t.Errorf("Go tests skipped: %s", out)
			}
		})
	}
}

// A result is posted on the pull request's head commit, so it must come from a
// scan of that commit: pull_request_target checks out the base by default.
func TestWrappersDecorateOnlyTheScannedHead(t *testing.T) {
	a := loadAction(t)
	_, steps, _ := loadTemplate(t)
	if got := a.step(t, "Decorate").Env["GATELO_HEAD_SHA"]; got != "${{ github.event.pull_request.head.sha }}" {
		t.Errorf("GATELO_HEAD_SHA = %q", got)
	}
	if got := steps["gatelo decorate"].Env["GATELO_ROOT"]; got != "$(GateloRoot)" {
		t.Errorf("GATELO_ROOT = %q", got)
	}
	if got := a.step(t, "Decorate").Env["GATELO_ROOT"]; got != "${{ steps.scan.outputs.root }}" {
		t.Errorf("action GATELO_ROOT = %q", got)
	}
	for name, c := range map[string]struct {
		checkout string
		shallow  bool
		platform bool // the platform names the checkout as its merge commit
		posted   bool
	}{
		"head":           {checkout: "head", posted: true},
		"merge":          {checkout: "merge", platform: true, posted: true},
		"shallow merge":  {checkout: "merge", shallow: true, platform: true, posted: true},
		"other merge":    {checkout: "merge"},
		"base":           {checkout: "base"},
		"not a checkout": {},
	} {
		t.Run(name, func(t *testing.T) {
			repo, base, head, merge := prCheckout(t)
			platform := strings.Repeat("0", 40)
			if c.platform {
				platform = merge
			}
			if id := map[string]string{"head": head, "base": base, "merge": merge}[c.checkout]; id != "" {
				if out, err := runBash(t, `git -C "$REPO" checkout -q "$ID"`, map[string]string{"REPO": repo, "ID": id}); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				if c.shallow {
					if err := os.WriteFile(filepath.Join(repo, ".git", "shallow"), []byte(id+"\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				repo = t.TempDir()
			}
			for wrapper, run := range map[string]struct{ script, warning string }{
				"action":   {`cd "$REPO"` + "\n" + a.step(t, "Decorate").Run, "::warning::"},
				"template": {steps["gatelo decorate"].Bash, "##vso[task.logissue type=warning]"},
			} {
				temp, calls := installFake(t)
				if err := os.WriteFile(calls, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				out, err := runBash(t, run.script, map[string]string{
					"GATELO_TEMP": temp, "GATELO_STAGING": temp,
					"REPO": repo, "GATELO_ROOT": repo, "RUNNER_TEMP": temp, "CALLS": calls, "GATELO_OUT": "g.sarif",
					"GATELO_SECURITY_DETAILS": "count", "GATELO_HEAD_SHA": head, "SYSTEM_PULLREQUEST_SOURCECOMMITID": head,
					"GIT_CEILING_DIRECTORIES": filepath.Dir(repo),
					"GITHUB_SHA":              platform, "BUILD_SOURCEVERSION": platform,
				})
				if err != nil {
					t.Fatalf("%s: %v\n%s", wrapper, err, out)
				}
				if got := strings.Contains(readFile(t, calls), "decorate "); got != c.posted {
					t.Errorf("%s: posted = %v: %s", wrapper, got, out)
				}
				if warned := strings.Contains(out, run.warning); warned == c.posted {
					t.Errorf("%s: warned = %v: %s", wrapper, warned, out)
				}
			}
		})
	}
}

// decorate reads gatelo.yml from its working directory, so it must run in the
// root that was scanned, and not at all when that root is unknown.
func TestWrappersDecorateInTheScannedRoot(t *testing.T) {
	_, steps, _ := loadTemplate(t)
	for name, known := range map[string]bool{"root": true, "no root": false} {
		t.Run(name, func(t *testing.T) {
			repo, _, head, merge := prCheckout(t)
			real, err := filepath.EvalSymlinks(repo)
			if err != nil {
				t.Fatal(err)
			}
			root, start := repo, t.TempDir()
			if !known {
				root, start = "", repo
			}
			for wrapper, script := range map[string]string{
				"action":   loadAction(t).step(t, "Decorate").Run,
				"template": steps["gatelo decorate"].Bash,
			} {
				temp, calls := installFake(t)
				if err := os.WriteFile(calls, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				out, err := runBash(t, `cd "$START"`+"\n"+script, map[string]string{
					"GATELO_TEMP": temp, "GATELO_STAGING": temp,
					"START": start, "GATELO_ROOT": root, "RUNNER_TEMP": temp, "CALLS": calls,
					"GATELO_OUT": "g.sarif", "GATELO_SECURITY_DETAILS": "count",
					"GATELO_HEAD_SHA": head, "SYSTEM_PULLREQUEST_SOURCECOMMITID": head,
					"GITHUB_SHA": merge, "BUILD_SOURCEVERSION": merge,
				})
				if err != nil {
					t.Fatalf("%s: %v\n%s", wrapper, err, out)
				}
				log := readFile(t, calls)
				if known && !strings.Contains(log, "cwd="+real+"\n") {
					t.Errorf("%s: not run in the root: %q %s", wrapper, log, out)
				}
				if !known && (log != "" || !strings.Contains(out, "warning")) {
					t.Errorf("%s: posted without a root: %q %s", wrapper, log, out)
				}
			}
		})
	}
}

// scanSteps runs each wrapper's scan step from dir.
func scanSteps(t *testing.T, dir, decorate, args string) map[string]struct {
	out, calls string
	err        error
} {
	t.Helper()
	_, steps, _ := loadTemplate(t)
	runs := map[string]struct {
		out, calls string
		err        error
	}{}
	for wrapper, script := range map[string]string{
		"action":   `cd "$DIR"` + "\n" + loadAction(t).step(t, "Scan").Run,
		"template": steps["gatelo scan"].Bash,
	} {
		temp, calls := installFake(t)
		output := filepath.Join(temp, "output")
		out, err := runBash(t, script, map[string]string{
			"GATELO_TEMP": temp, "GATELO_STAGING": temp,
			"DIR": dir, "GATELO_ROOT": dir, "GATELO_BASE": "", "GATELO_GATE_OUTSIDE_PR": "True",
			"RUNNER_TEMP": temp, "CALLS": calls, "GITHUB_STEP_SUMMARY": filepath.Join(temp, "summary"),
			"GITHUB_OUTPUT": output, "GATELO_ENGINES": "gitleaks", "GATELO_ARGS": args,
			"GATELO_OUT": "g.sarif", "GATELO_DECORATE": decorate,
		})
		runs[wrapper] = struct {
			out, calls string
			err        error
		}{out + readFile(t, output), readFile(t, calls), err}
	}
	return runs
}

// The user's arguments come from the pipeline, and a root, config or result
// among them would make decorate describe something other than what was scanned.
func TestWrappersRefuseOverridesWhenDecorating(t *testing.T) {
	for _, args := range []string{"--root sub", "-root=sub", "--config c.yml", "--config=c.yml",
		"--result r.json", "-result=r.json", "--out o.sarif", "-out=o.sarif", "--sarif a.sarif --root sub"} {
		for wrapper, run := range scanSteps(t, t.TempDir(), "true", args) {
			if run.err == nil || run.calls != "" || !strings.Contains(run.out, "not allowed in args") {
				t.Errorf("%s, %q: err %v, calls %q, %s", wrapper, args, run.err, run.calls, run.out)
			}
		}
		for wrapper, run := range scanSteps(t, t.TempDir(), "false", args) {
			if run.err != nil || !strings.Contains(run.calls, args) {
				t.Errorf("%s without decorate, %q: err %v, calls %q, %s", wrapper, args, run.err, run.calls, run.out)
			}
		}
	}
}

func TestWrappersResolveTheRootOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	record := map[string]string{
		"action":   "root=" + real + "\n",
		"template": "##vso[task.setvariable variable=GateloRoot]" + real + "\n",
	}
	for wrapper, run := range scanSteps(t, link, "true", "") {
		if run.err != nil || !strings.Contains(run.calls, "--root "+real+" ") || !strings.Contains(run.out, record[wrapper]) {
			t.Errorf("%s: err %v, calls %q, %s", wrapper, run.err, run.calls, run.out)
		}
	}
}

// The scan prints repository-influenced text before the step that holds the
// token, so it must not be able to act as an agent logging command.
func TestTemplateScanCannotReachTheTokenStep(t *testing.T) {
	_, steps, _ := loadTemplate(t)
	scan := steps["gatelo scan"]
	if scan.Target.Commands != "restricted" {
		t.Errorf("scan target commands = %q, want restricted", scan.Target.Commands)
	}
	// Only the two variables the step sets itself. PATH is absent, which also
	// refuses task.prependpath.
	want := []any{"GateloScanStatus", "GateloRoot"}
	if !reflect.DeepEqual(scan.Target.SettableVariables, want) {
		t.Errorf("scan settableVariables = %v, want %v", scan.Target.SettableVariables, want)
	}

	temp, calls := installFake(t)
	injected := "x ##vso[task.setvariable variable=GateloRoot;isreadonly=true]/evil ##[command]y"
	out, err := runBash(t, scan.Bash, map[string]string{
		"CALLS": calls, "FAKE_SCAN": "1", "FAKE_SCAN_OUTPUT": injected,
		"GATELO_ENGINES": "gitleaks", "GATELO_ROOT": t.TempDir(), "GATELO_BASE": "",
		"GATELO_ARGS": "", "GATELO_GATE_OUTSIDE_PR": "true", "GATELO_DECORATE": "false",
		"GATELO_TEMP": temp, "GATELO_STAGING": t.TempDir(),
	})
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("scan exit = %v, want the gate's 1\n%s", err, out)
	}
	if got := strings.Count(out, "/evil"); got != 2 {
		t.Errorf("scan output shown %d times, want stdout and stderr\n%s", got, out)
	}
	if strings.Contains(out, "##vso[task.setvariable variable=GateloRoot") || strings.Contains(out, "##[") {
		t.Errorf("a logging command from the scan survived\n%s", out)
	}
}

// The decorate and report steps print text taken from the SARIF and the platform's
// replies. Logging commands in that text must not reach the agent, and the agent
// lets neither step set a variable or run a command it does not need.
func TestTemplateTokenStepsNeutraliseLoggingCommands(t *testing.T) {
	_, steps, _ := loadTemplate(t)
	injected := "x ##vso[task.setvariable variable=Evil]/evil ##[command]y"
	for _, name := range []string{"gatelo decorate", "gatelo report"} {
		t.Run(name, func(t *testing.T) {
			step := steps[name]
			if step.Target.Commands != "restricted" {
				t.Errorf("target commands = %q, want restricted", step.Target.Commands)
			}
			if step.Target.SettableVariables != "none" {
				t.Errorf("settableVariables = %v, want none", step.Target.SettableVariables)
			}
			repo, _, head, _ := prCheckout(t)
			if out, err := runBash(t, `git -C "$REPO" checkout -q "$ID"`, map[string]string{"REPO": repo, "ID": head}); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			temp, calls := installFake(t)
			staging := t.TempDir()
			if err := os.MkdirAll(filepath.Join(staging, "gatelo"), 0o700); err != nil {
				t.Fatal(err)
			}
			out, err := runBash(t, step.Bash, map[string]string{
				"CALLS": calls, "FAKE_OUTPUT": injected, "FAKE_DECORATE": "1", "FAKE_REPORT": "2",
				"GATELO_TEMP": temp, "GATELO_STAGING": staging, "GATELO_ROOT": repo,
				"GATELO_SECURITY_DETAILS": "count", "SYSTEM_PULLREQUEST_SOURCECOMMITID": head,
				"GIT_CEILING_DIRECTORIES": filepath.Dir(repo),
				"BUILD_SOURCEBRANCH":      "refs/heads/main", "GATELO_REPORT_BRANCHES": "main",
				"GATELO_REPORT_DRY_RUN": "true",
			})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if !strings.Contains(readFile(t, calls), strings.TrimPrefix(name, "gatelo ")+" ") {
				t.Fatalf("step did not run gatelo\n%s", out)
			}
			if got := strings.Count(out, "/evil"); got != 2 {
				t.Errorf("output shown %d times, want stdout and stderr\n%s", got, out)
			}
			if strings.Contains(out, "##vso[task.setvariable") || strings.Contains(out, "##[command") {
				t.Errorf("a logging command survived\n%s", out)
			}
			if !strings.Contains(out, "##vso[task.logissue type=warning]") {
				t.Errorf("failure was not warned\n%s", out)
			}
		})
	}
}
