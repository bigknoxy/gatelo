package decoratecmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/decorate/github"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
	"gatelo/internal/tracker"
)

var update = flag.Bool("update", false, "rewrite golden files")

const (
	sha    = "0123456789012345678901234567890123456789"
	token  = "cli-test-token-value"
	result = `{"schema":1,"head_sha":"` + sha + `","status":"failed","conditions":[{"metric":"new_findings","min_severity":"major","op":"gt","threshold":0,"value":2,"status":"failed","detail":"2 new findings"}],"gatelo_version":"dev","counts":{"findings":2,"new_findings":2,"suppressed":0}}`
)

// files writes a SARIF file with one plain and one security finding, and a
// gate result.
func files(t *testing.T) (dir string, args []string) {
	t.Helper()
	dir = t.TempDir()
	var b bytes.Buffer
	err := sarif.WriteRun(&b, sarif.Tool{Name: "gatelo"}, []model.Finding{
		{EngineID: "ruff", EngineRuleID: "PLAIN1", Message: "plain message", Severity: model.SeverityMajor, IsNewCode: true,
			Location: model.Location{Path: "a.py", StartLine: 3}},
		{EngineID: "gosec", EngineRuleID: "G401", Message: "weak hash", Severity: model.SeverityMinor, IsNewCode: true,
			Location: model.Location{Path: "b.go", StartLine: 4}},
	}, nil, nil, sarif.MarkOldCode())
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "r.sarif"), b.String())
	write(t, filepath.Join(dir, "r.json"), result)
	return dir, []string{"--sarif", filepath.Join(dir, "r.sarif"), "--result", filepath.Join(dir, "r.json")}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

var (
	githubEnv = map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_TOKEN": token,
		"GITHUB_REPOSITORY": "owner/name", "GITHUB_SHA": sha}
	adoEnv = map[string]string{"TF_BUILD": "True", "SYSTEM_COLLECTIONURI": "https://dev.azure.example/org/",
		"SYSTEM_TEAMPROJECTID": "project-id", "BUILD_REPOSITORY_ID": "repo-id",
		"SYSTEM_PULLREQUEST_PULLREQUESTID": "7", "SYSTEM_PULLREQUEST_SOURCECOMMITID": sha,
		"SYSTEM_ACCESSTOKEN": token}
)

type fake struct {
	status     int
	visibility string
	methods    []string
	bodies     strings.Builder
}

func (f *fake) Do(_ context.Context, method, url string, _ http.Header, body []byte) (*tracker.Response, error) {
	f.methods = append(f.methods, method+" "+url)
	f.bodies.Write(body)
	if f.status == 0 {
		return nil, errors.New("no network\n::error::injected")
	}
	reply := `{"id":1}`
	switch {
	case strings.Contains(url, "/_apis/projects/"):
		reply = `{"visibility":"` + f.visibility + `"}`
	case strings.Contains(url, "/iterations?"):
		reply = `{"value":[{"id":1,"sourceRefCommit":{"commitId":"` + sha + `"}}]}`
	case strings.Contains(url, "connectionData"):
		reply = `{"authenticatedUser":{"id":"me"}}`
	}
	status := f.status
	if status == http.StatusCreated && method != http.MethodPost {
		status = http.StatusOK
	}
	return &tracker.Response{Status: status, Header: http.Header{}, Body: []byte(reply)}, nil
}

func exec(env map[string]string, d github.Doer, args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = run(context.Background(), args, func(k string) string { return env[k] }, &o, &e, d)
	return code, o.String(), e.String()
}

func with(env map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

func TestUsageErrors(t *testing.T) {
	dir, ok := files(t)
	write(t, filepath.Join(dir, "bad.yml"), "version: 2\n")
	for name, c := range map[string]struct {
		env  map[string]string
		args []string
		want string
	}{
		"no sarif":     {githubEnv, ok[2:], "--sarif"},
		"no result":    {githubEnv, ok[:2], "--result"},
		"arguments":    {githubEnv, append([]string{"extra"}, ok...), "unexpected"},
		"unknown flag": {githubEnv, []string{"--nope"}, "nope"},
		"platform":     {githubEnv, append([]string{"--platform", "other"}, ok...), "--platform"},
		"no platform":  {nil, ok, "GITHUB_ACTIONS"},
		"two":          {with(githubEnv, "TF_BUILD", "True"), ok, "--platform"},
		"details":      {githubEnv, append([]string{"--security-details", "all"}, ok...), "--security-details"},
		"config":       {githubEnv, append([]string{"--config", filepath.Join(dir, "bad.yml")}, ok...), "version"},
		"no config":    {githubEnv, append([]string{"--config", filepath.Join(dir, "none.yml")}, ok...), "none.yml"},
		"github token": {with(githubEnv, "GITHUB_TOKEN", ""), ok, "GITHUB_TOKEN"},
		"ado token":    {with(adoEnv, "SYSTEM_ACCESSTOKEN", ""), ok, "SYSTEM_ACCESSTOKEN"},
	} {
		d := &fake{status: http.StatusCreated}
		code, _, errOut := exec(c.env, d, c.args...)
		if code != 2 || !strings.Contains(errOut, c.want) || strings.Contains(errOut, token) {
			t.Errorf("%s: code %d, stderr %q", name, code, errOut)
		}
		if len(d.methods) != 0 {
			t.Errorf("%s: sent %v", name, d.methods)
		}
	}
}

func TestPostAndExitCodes(t *testing.T) {
	_, args := files(t)
	for name, env := range map[string]map[string]string{"github": githubEnv, "ado": adoEnv} {
		status := http.StatusCreated
		if name == "ado" {
			status = http.StatusOK
		}
		d := &fake{status: status}
		// A failed gate still decorates successfully: only scan fails the build.
		if code, _, errOut := exec(env, d, args...); code != 0 || len(d.methods) == 0 {
			t.Errorf("%s: code %d, %v, %q", name, code, d.methods, errOut)
		}
		code, _, errOut := exec(env, &fake{}, args...)
		if code != 3 || strings.Contains(errOut, "\n::") || !strings.HasPrefix(errOut, "gatelo decorate: ") {
			t.Errorf("%s: code %d, stderr %q", name, code, errOut)
		}
	}
}

// A result is posted on the pull request, so it must name the pull request's
// head commit or the merge commit the platform built for it.
func TestOnlyTheScannedCommitIsDecorated(t *testing.T) {
	const merge = "1111111111111111111111111111111111111111"
	const other = "2222222222222222222222222222222222222222"
	dir, args := files(t)
	event := filepath.Join(dir, "event.json")
	write(t, event, `{"pull_request":{"head":{"sha":"`+sha+`","repo":{"full_name":"owner/name"}}}}`)
	githubPR := with(githubEnv, "GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", event, "GITHUB_SHA", merge)
	for name, c := range map[string]struct {
		env     map[string]string
		scanned string
		posted  bool
	}{
		"github head":  {githubPR, sha, true},
		"github merge": {githubPR, merge, true},
		"github other": {githubPR, other, false},
		"github none":  {githubPR, "", false},
		// There GITHUB_SHA is the base branch, which is not what was proposed.
		"github target": {with(githubPR, "GITHUB_EVENT_NAME", "pull_request_target"), merge, false},
		"github push":   {with(githubEnv, "GITHUB_EVENT_NAME", "push"), sha, true},
		"ado head":      {adoEnv, sha, true},
		"ado merge":     {with(adoEnv, "BUILD_SOURCEVERSION", merge), merge, true},
		"ado other":     {with(adoEnv, "BUILD_SOURCEVERSION", merge), other, false},
		"ado none":      {adoEnv, "", false},
	} {
		field := `"head_sha":"` + c.scanned + `",`
		if c.scanned == "" {
			field = ""
		}
		write(t, filepath.Join(dir, "r.json"), strings.Replace(result, `"head_sha":"`+sha+`",`, field, 1))
		status := http.StatusCreated
		if c.env["TF_BUILD"] != "" {
			status = http.StatusOK
		}
		d := &fake{status: status}
		code, _, errOut := exec(c.env, d, args...)
		if c.posted && (code != 0 || len(d.methods) == 0) {
			t.Errorf("%s: code %d, %v, %q", name, code, d.methods, errOut)
		}
		if !c.posted && (code != 3 || len(d.methods) != 0 || !strings.Contains(errOut, "head_sha")) {
			t.Errorf("%s: code %d, %v, %q", name, code, d.methods, errOut)
		}
	}
}

func TestUnreadableInputPostsNothing(t *testing.T) {
	dir, args := files(t)
	write(t, filepath.Join(dir, "r.json"), "{")
	d := &fake{status: http.StatusCreated}
	if code, _, errOut := exec(githubEnv, d, args...); code != 3 || len(d.methods) != 0 {
		t.Errorf("code %d, %v, %q", code, d.methods, errOut)
	}
}

func TestForkIsSkipped(t *testing.T) {
	dir, args := files(t)
	event := filepath.Join(dir, "event.json")
	write(t, event, `{"pull_request":{"head":{"sha":"`+sha+`","repo":{"full_name":"else/name"}}}}`)
	for name, env := range map[string]map[string]string{
		"github": with(githubEnv, "GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", event),
		"ado":    with(adoEnv, "SYSTEM_PULLREQUEST_ISFORK", "True"),
		"github, no token": with(githubEnv, "GITHUB_EVENT_NAME", "pull_request", "GITHUB_EVENT_PATH", event,
			"GITHUB_TOKEN", ""),
		"ado, no token":  with(adoEnv, "SYSTEM_PULLREQUEST_ISFORK", "True", "SYSTEM_ACCESSTOKEN", ""),
		"ado, only fork": {"TF_BUILD": "True", "SYSTEM_PULLREQUEST_ISFORK": "True"},
	} {
		// With and without an injected client: the real one must not be built.
		d := &fake{status: http.StatusOK}
		for _, doer := range []github.Doer{d, nil} {
			code, out, errOut := exec(env, doer, args...)
			if code != 0 || !strings.Contains(out, "skipped") || !strings.Contains(out, "fork") {
				t.Errorf("%s: code %d, %q, %q", name, code, out, errOut)
			}
		}
		if len(d.methods) != 0 {
			t.Errorf("%s: sent %v", name, d.methods)
		}
	}
}

// Details are shown only when the pipeline passes --security-details show and
// the config, which the pull request controls, does not lower it to count.
func TestSecurityDetailsPrecedence(t *testing.T) {
	dir, args := files(t)
	configs := map[string][]string{"no config": nil}
	for _, v := range []string{"show", "count"} {
		p := filepath.Join(dir, v+".yml")
		write(t, p, "version: 1\ndecoration:\n  security_details: "+v+"\n")
		configs["config "+v] = []string{"--config", p}
	}
	flags := map[string][]string{
		"no flag":    nil,
		"flag show":  {"--security-details", "show"},
		"flag count": {"--security-details", "count"},
	}
	githubWith := func(private string) map[string]string {
		p := filepath.Join(dir, private+".json")
		write(t, p, `{"repository":{"private":`+private+`}}`)
		return with(githubEnv, "GITHUB_EVENT_PATH", p)
	}
	platforms := map[string]struct {
		env        map[string]string
		visibility string
		status     int
	}{
		"github unknown": {env: githubEnv, status: http.StatusCreated},
		"github public":  {env: githubWith("false"), status: http.StatusCreated},
		"github private": {env: githubWith("true"), status: http.StatusCreated},
		"ado unknown":    {env: adoEnv, status: http.StatusOK},
		"ado public":     {env: adoEnv, visibility: "public", status: http.StatusOK},
		"ado private":    {env: adoEnv, visibility: "private", status: http.StatusOK},
	}
	for platform, p := range platforms {
		for flagName, flagArgs := range flags {
			for configName, configArgs := range configs {
				name := platform + ", " + flagName + ", " + configName
				d := &fake{status: p.status, visibility: p.visibility}
				extra := append(append([]string{}, flagArgs...), configArgs...)
				if code, _, errOut := exec(p.env, d, append(extra, args...)...); code != 0 {
					t.Errorf("%s: code %d, %q", name, code, errOut)
				}
				want := flagName == "flag show" && configName != "config count"
				if got := strings.Contains(d.bodies.String(), "weak hash"); got != want {
					t.Errorf("%s: details shown = %v", name, got)
				}
				if !strings.Contains(d.bodies.String(), "plain message") {
					t.Errorf("%s: plain finding missing", name)
				}
			}
		}
	}
}

func TestConfigIsReadFromTheWorkingDirectory(t *testing.T) {
	dir, args := files(t)
	write(t, filepath.Join(dir, "gatelo.yml"), "version: 1\ndecoration:\n  security_details: count\n")
	t.Chdir(dir)
	d := &fake{status: http.StatusCreated}
	args = append([]string{"--security-details", "show"}, args...)
	if code, _, errOut := exec(githubEnv, d, args...); code != 0 || strings.Contains(d.bodies.String(), "weak hash") {
		t.Errorf("code %d, %q", code, errOut)
	}
}

func TestDryRun(t *testing.T) {
	_, args := files(t)
	for name, env := range map[string]map[string]string{"github": githubEnv, "ado": adoEnv} {
		d := &fake{}
		code, out, errOut := exec(env, d, append([]string{"--dry-run"}, args...)...)
		if code != 0 || len(d.methods) != 0 || strings.Contains(out+errOut, token) {
			t.Fatalf("%s: code %d, %v, %q", name, code, d.methods, errOut)
		}
		golden := filepath.Join("testdata", "dry-run-"+name+".txt")
		if *update {
			write(t, golden, out)
		}
		want, err := os.ReadFile(golden)
		if err != nil || out != string(want) {
			t.Errorf("%s: output differs from %s (%v):\n%s", name, golden, err, out)
		}
	}
}

func TestDryRunOutsideCI(t *testing.T) {
	_, args := files(t)
	for _, platform := range []string{"github", "ado"} {
		code, out, errOut := exec(nil, nil, append([]string{"--dry-run", "--platform", platform}, args...)...)
		if code != 0 || !strings.Contains(out, "plain message") || !strings.Contains(errOut, "placeholder") {
			t.Errorf("%s: code %d, %q, %q", platform, code, out, errOut)
		}
	}
}
