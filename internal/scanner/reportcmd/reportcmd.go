// Package reportcmd implements gatelo report: it files SARIF findings as
// tracker items (GitHub issues, Azure DevOps work items). It never changes
// the gate result and reads credentials from the environment only.
package reportcmd

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
	"gatelo/internal/tracker"
	"gatelo/internal/tracker/ado"
	"gatelo/internal/tracker/github"
)

const usage = `Usage: gatelo report --sarif FILE [options]

Options:
  --sarif FILE     SARIF 2.1.0 input, gatelo's or another tool's (repeatable, required)
  --tracker KIND   github or ado (default: tracker.kind from the configuration)
  --config FILE    configuration file (default: gatelo.yml when present)
  --dry-run        print the planned actions as JSON; no network, no token
  --max-new N      new items this run (overrides tracker.max_new_per_run; at most 10000)

Refuses to run for pull request builds. Credentials come from the environment:
  github: GITHUB_TOKEN, GITHUB_REPOSITORY (owner/repo), GITHUB_API_URL (optional)
  ado:    SYSTEM_ACCESSTOKEN, SYSTEM_COLLECTIONURI, SYSTEM_TEAMPROJECT,
          GATELO_ADO_BOT_IDENTITY
`

// BackendParams is everything needed to build a tracker backend. Token is
// never printed.
type BackendParams struct {
	Kind     string
	Tracker  config.Tracker
	Token    string
	APIURL   string // github, optional
	Owner    string // github
	Repo     string // github
	OrgURL   string // ado
	Project  string // ado
	BotIdent string // ado
	MaxCalls int
}

// Factory builds a Backend from validated parameters.
type Factory func(BackendParams) (tracker.Backend, error)

type paths []string

func (p *paths) String() string { return strings.Join(*p, ",") }
func (p *paths) Set(v string) error {
	if v == "" {
		return errors.New("path must not be empty")
	}
	*p = append(*p, v)
	return nil
}

// Run is the command entry point using the process environment and the real
// GitHub and Azure DevOps backends.
func Run(args []string, stdout, stderr io.Writer) int {
	return RunWith(args, stdout, stderr, os.Getenv, DefaultFactory)
}

// DefaultFactory builds the real backend for p.Kind.
//
// The HTTP call budget (tracker.Client MaxCalls) is set from p.MaxCalls.
func DefaultFactory(p BackendParams) (tracker.Backend, error) {
	switch p.Kind {
	case config.KindGitHub:
		return github.New(github.Config{APIURL: p.APIURL, Owner: p.Owner, Repo: p.Repo,
			Token: p.Token, Labels: p.Tracker.GitHub.Labels, MaxCalls: p.MaxCalls})
	case config.KindADO:
		return ado.New(ado.Config{OrgURL: p.OrgURL, Project: p.Project, Token: p.Token,
			BotIdentity: p.BotIdent, AreaPath: p.Tracker.ADO.AreaPath,
			WorkItemType: p.Tracker.ADO.WorkItemType, Tags: p.Tracker.ADO.Tags, CloseState: p.Tracker.ADO.CloseState, MaxCalls: p.MaxCalls})
	}
	return nil, fmt.Errorf("unknown tracker %q", p.Kind)
}

type applied struct {
	Key string `json:"key"`
	Op  string `json:"op"`
	ID  string `json:"id,omitempty"`
}

type failed struct {
	Key   string `json:"key"`
	Op    string `json:"op"`
	Error string `json:"error"`
}

// RunWith is Run with an injectable environment and backend factory.
func RunWith(args []string, stdout, stderr io.Writer, getenv func(string) string, factory Factory) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var configPath, kind string
	var dryRun bool
	var maxNew int
	var sarifPaths paths
	fs.Var(&sarifPaths, "sarif", "")
	fs.StringVar(&kind, "tracker", "", "")
	fs.StringVar(&configPath, "config", "", "")
	fs.BoolVar(&dryRun, "dry-run", false, "")
	fs.IntVar(&maxNew, "max-new", 0, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	maxNewSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-new" {
			maxNewSet = true
		}
	})
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "gatelo report: "+format+"\n", a...)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "gatelo report: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		fs.Usage()
		return 2
	}
	if len(sarifPaths) == 0 {
		fmt.Fprintln(stderr, "gatelo report: --sarif is required")
		fs.Usage()
		return 2
	}
	if kind != "" && kind != config.KindGitHub && kind != config.KindADO {
		return fail("--tracker must be github or ado, got %q", kind)
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		return fail("%v", err)
	}
	tcfg := cfg.Tracker
	if maxNewSet {
		if maxNew < 0 || maxNew > config.MaxTrackerCap {
			return fail("--max-new must be between 0 and %d", config.MaxTrackerCap)
		}
		tcfg.MaxNewPerRun = maxNew
	}
	if kind == "" {
		kind = tcfg.Kind
	}
	dry := dryRun || !tcfg.Enabled

	if err := RefusePullRequest(getenv); err != nil {
		return fail("%v", err)
	}
	branch := getenv("GITHUB_REF_NAME")
	if branch == "" {
		branch = strings.TrimPrefix(getenv("BUILD_SOURCEBRANCH"), "refs/heads/")
	}
	switch {
	case branch == "" && !dry:
		return fail("cannot determine the current branch (GITHUB_REF_NAME or BUILD_SOURCEBRANCH); use --dry-run to plan anyway")
	case branch != "" && !contains(tcfg.Branches, branch):
		return fail("branch %q is not in tracker.branches", branch)
	}

	var findings []model.Finding
	var inputs []sarifInput
	for _, p := range sarifPaths {
		in, err := readSARIF(p)
		if err != nil {
			return fail("%v", err)
		}
		if len(in.skipped) > 0 {
			fmt.Fprintf(stderr, "gatelo report: SARIF %q: skipped %d result(s), first: %s\n", p, len(in.skipped), in.skipped[0].Reason)
		}
		findings = append(findings, in.findings...)
		inputs = append(inputs, in)
	}
	groups := tracker.GroupFindings(findings, tcfg.GroupBy, tcfg.ExcludeEngines)
	var complete tracker.CompleteEngines
	if tcfg.CloseMissing {
		complete = completeEngines(inputs, tcfg.ExcludeEngines)
	}

	if dry {
		// There are no existing items to close in a dry run; complete_engines
		// shows which engines a real run could close items for.
		actions := tracker.PlanWith(groups, nil, tcfg, complete)
		out := map[string]any{"dry_run": true, "groups": len(groups), "actions": actions}
		if len(complete) > 0 {
			out["complete_engines"] = complete
		}
		return emit(stdout, stderr, out, 0)
	}

	if kind == "" {
		return fail("no tracker: pass --tracker github|ado or set tracker.kind")
	}
	params, err := paramsFromEnv(kind, tcfg, getenv)
	if err != nil {
		return fail("%v", err)
	}
	// Budget: list pages, then per action a patch plus a revision read (ADO),
	// plus slack for retries on pagination.
	params.MaxCalls = tracker.DefaultMaxCalls + 3*(tcfg.MaxOpen+tcfg.MaxNewPerRun+tcfg.MaxClosePerRun+2)
	be, err := factory(params)
	if err != nil {
		return fail("%v", err)
	}

	ctx := context.Background()
	existing, err := be.List(ctx)
	if err != nil {
		return fail("listing tracker items: %v", err)
	}
	actions := tracker.PlanWith(groups, existing, tcfg, complete)
	opts := renderOptions(kind, getenv)

	done := []applied{}
	bad := []failed{}
	for _, a := range actions {
		key, id, err := apply(ctx, be, a, existing, opts)
		if err != nil {
			bad = append(bad, failed{Key: key, Op: a.Op, Error: err.Error()})
			continue
		}
		done = append(done, applied{Key: key, Op: a.Op, ID: id})
	}
	code := 0
	if len(bad) > 0 {
		code = 2
	}
	return emit(stdout, stderr, map[string]any{"dry_run": false, "applied": done, "failed": bad}, code)
}

// RefusePullRequest returns an error when the environment says the build is a
// pull request build. It is defence in depth only: the PR controls the process
// and its environment, so the real control is the CI condition that keeps the
// step off PR builds. gatelo fix uses it too.
func RefusePullRequest(getenv func(string) string) error {
	if ev := getenv("GITHUB_EVENT_NAME"); ev == "pull_request" || ev == "pull_request_target" {
		return fmt.Errorf("refusing to run for a pull request build (GITHUB_EVENT_NAME=%s)", ev)
	}
	if getenv("BUILD_REASON") == "PullRequest" {
		return errors.New("refusing to run for a pull request build (BUILD_REASON=PullRequest)")
	}
	return nil
}

func emit(stdout, stderr io.Writer, v any, code int) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "gatelo report: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "%s\n", b)
	return code
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func loadConfig(path string) (*config.Config, error) {
	if path != "" {
		return config.Load(path)
	}
	if _, err := os.Stat("gatelo.yml"); err == nil {
		return config.Load("gatelo.yml")
	}
	return config.Default(), nil
}

// sarifInput is what one --sarif file contributes.
type sarifInput struct {
	findings []model.Finding
	skipped  []sarif.Skip
	engines  map[string]sarif.EngineRun // from the gatelo/engines run property
	external bool                       // results held outside the file
}

func readSARIF(p string) (sarifInput, error) {
	f, err := os.Open(p)
	if err != nil {
		return sarifInput{}, fmt.Errorf("SARIF %q: %w", p, err)
	}
	res, perr := sarif.Parse(f, sarif.Options{})
	cerr := f.Close()
	if perr != nil {
		return sarifInput{}, fmt.Errorf("SARIF %q: %w", p, perr)
	}
	if cerr != nil {
		return sarifInput{}, fmt.Errorf("SARIF %q: %w", p, cerr)
	}
	return sarifInput{findings: res.Findings, skipped: res.Skipped, engines: res.Engines, external: res.ExternalResults}, nil
}

// completeEngines returns the engines whose findings are all in the inputs.
// An engine is complete only if every input that mentions it, by a finding or
// by a gatelo/engines entry, records it as complete, and that input skipped
// no result and has no external results. An input that holds findings of an
// engine without recording it (foreign SARIF) makes the engine incomplete.
// Excluded engines are never complete: their findings are not tracked.
func completeEngines(inputs []sarifInput, exclude []string) tracker.CompleteEngines {
	ok := map[string]bool{}
	version := map[string]string{}
	mark := func(id string, good bool) {
		prev, seen := ok[id]
		ok[id] = (!seen || prev) && good
	}
	for _, in := range inputs {
		clean := len(in.skipped) == 0 && !in.external
		mentioned := map[string]bool{}
		for _, f := range in.findings {
			mentioned[f.EngineID] = true
		}
		for id := range in.engines {
			mentioned[id] = true
		}
		for id := range mentioned {
			e, recorded := in.engines[id]
			mark(id, recorded && e.Complete && clean)
			if recorded && version[id] == "" {
				version[id] = e.Version
			}
		}
	}
	for _, id := range exclude {
		delete(ok, id)
	}
	out := tracker.CompleteEngines{}
	for id, good := range ok {
		if good && tracker.ValidEngineID(id) {
			out[id] = version[id]
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// paramsFromEnv reads credentials and coordinates; a missing variable is
// reported by name only.
func paramsFromEnv(kind string, t config.Tracker, getenv func(string) string) (BackendParams, error) {
	p := BackendParams{Kind: kind, Tracker: t}
	need := func(name string) (string, error) {
		v := getenv(name)
		if v == "" {
			return "", fmt.Errorf("environment variable %s is required", name)
		}
		return v, nil
	}
	var err error
	if kind == config.KindGitHub {
		if p.Token, err = need("GITHUB_TOKEN"); err != nil {
			return p, err
		}
		repo, err := need("GITHUB_REPOSITORY")
		if err != nil {
			return p, err
		}
		o, r, ok := strings.Cut(repo, "/")
		if !ok || o == "" || r == "" || strings.Contains(r, "/") {
			return p, errors.New("environment variable GITHUB_REPOSITORY must be owner/repo")
		}
		p.Owner, p.Repo = o, r
		p.APIURL = getenv("GITHUB_API_URL")
		return p, nil
	}
	if p.Token, err = need("SYSTEM_ACCESSTOKEN"); err != nil {
		return p, err
	}
	if p.OrgURL, err = need("SYSTEM_COLLECTIONURI"); err != nil {
		return p, err
	}
	if p.Project, err = need("SYSTEM_TEAMPROJECT"); err != nil {
		return p, err
	}
	if p.BotIdent, err = need("GATELO_ADO_BOT_IDENTITY"); err != nil {
		return p, err
	}
	return p, nil
}

func renderOptions(kind string, getenv func(string) string) tracker.RenderOptions {
	if kind == config.KindGitHub {
		o := tracker.RenderOptions{Platform: tracker.PlatformGitHub, RunID: getenv("GITHUB_RUN_ID")}
		if srv, repo := getenv("GITHUB_SERVER_URL"), getenv("GITHUB_REPOSITORY"); o.RunID != "" && srv != "" && repo != "" {
			o.RunURL = srv + "/" + repo + "/actions/runs/" + o.RunID
		}
		return o
	}
	o := tracker.RenderOptions{Platform: tracker.PlatformADO, RunID: getenv("BUILD_BUILDNUMBER")}
	if id := getenv("BUILD_BUILDID"); id != "" && getenv("SYSTEM_COLLECTIONURI") != "" && getenv("SYSTEM_TEAMPROJECT") != "" {
		o.RunURL = strings.TrimRight(getenv("SYSTEM_COLLECTIONURI"), "/") + "/" + getenv("SYSTEM_TEAMPROJECT") + "/_build/results?buildId=" + id
	}
	return o
}

// apply performs one planned action and returns the key and item ID.
func apply(ctx context.Context, be tracker.Backend, a tracker.Action, existing []tracker.Item, opts tracker.RenderOptions) (key, id string, err error) {
	key = a.Key
	g := a.Group
	if a.Op == tracker.OpClose {
		it, ok := oldestBotItem(existing, a.Key)
		if !ok || it.ID != a.ItemID {
			return key, a.ItemID, errors.New("close target is not the trusted item")
		}
		body, err := tracker.RenderClosed(a.Key, it.EngineID, a.Reason, opts)
		if err != nil {
			return key, a.ItemID, err
		}
		return key, a.ItemID, be.Close(ctx, a.ItemID, "", body)
	}
	if a.Op == tracker.OpSummary {
		key = tracker.SummaryKey
		sg := tracker.Group{Key: tracker.SummaryKey, Kind: tracker.KindRule, EngineID: "gatelo",
			RuleID: "overflow", Count: a.OverflowCount,
			Title: fmt.Sprintf("gatelo: %d more finding groups not filed", a.OverflowCount)}
		g = &sg
	}
	if g == nil {
		return key, "", errors.New("action has no group")
	}
	title, body, err := tracker.Render(*g, opts)
	if err != nil {
		return key, "", err
	}
	switch a.Op {
	case tracker.OpCreate:
		id, err = be.Create(ctx, a.Key, title, body)
	case tracker.OpUpdate:
		id = a.ItemID
		err = be.Update(ctx, a.ItemID, title, body)
	case tracker.OpReopen:
		id = a.ItemID
		err = be.Reopen(ctx, a.ItemID, title, body)
	case tracker.OpSummary:
		it, ok := oldestBotItem(existing, tracker.SummaryKey)
		switch {
		case ok && it.State == tracker.StateOpen:
			id = it.ID
			err = be.Update(ctx, it.ID, title, body)
		case ok:
			id = it.ID
			err = be.Reopen(ctx, it.ID, title, body)
		default:
			id, err = be.Create(ctx, tracker.SummaryKey, title, body)
		}
	default:
		err = fmt.Errorf("unsupported op %q", a.Op)
	}
	return key, id, err
}

func oldestBotItem(items []tracker.Item, key string) (tracker.Item, bool) {
	var c []tracker.Item
	for _, it := range items {
		if it.CreatedByBot && it.Key == key {
			c = append(c, it)
		}
	}
	if len(c) == 0 {
		return tracker.Item{}, false
	}
	sort.Slice(c, func(i, j int) bool {
		if !c[i].Created.Equal(c[j].Created) {
			return c[i].Created.Before(c[j].Created)
		}
		return c[i].ID < c[j].ID
	})
	return c[0], true
}

// RenderOptionsFor returns the run link options for a platform kind
// (config.KindGitHub or config.KindADO) from the CI environment.
func RenderOptionsFor(kind string, getenv func(string) string) tracker.RenderOptions {
	return renderOptions(kind, getenv)
}
