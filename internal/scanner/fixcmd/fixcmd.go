// Package fixcmd implements gatelo fix: it applies deterministic fixers (ruff
// --fix, npm audit fix) to the findings of a SARIF file in a clean git
// worktree of HEAD, re-runs the engines and the configured test command, and
// keeps the patch only if the target findings are gone, nothing new appears,
// the diff stays within the guard and limits, and the tests pass. It never
// commits, pushes or touches the source checkout; opening a PR is a separate
// step that consumes the patch.
package fixcmd

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/dedup"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/reportcmd"
	"gatelo/internal/scanner/sarif"
	"gatelo/internal/scanner/scancmd"
)

const usage = `Usage: gatelo fix --sarif FILE --classes LIST [options]

Options:
  --sarif FILE     SARIF 2.1.0 input, as written by gatelo scan --out (required)
  --classes LIST   comma-separated fix classes: ruff, npm-audit (required)
  --dry-run        print the plan as JSON; no worktree, no fixer, no patch
  --config FILE    configuration file, relative to --root (default: gatelo.yml when present)
  --root DIR       repository root, or a directory in it (default: current directory)
  --open-pr        open one DRAFT pull request per accepted class (never merges)
  --platform KIND  github or ado (default: tracker.kind, then the CI environment)
  --base-branch B  PR target branch (default: the repository default branch)
  --remote NAME    git remote to push to (default: origin)
  --out FILE       write the JSON result here too (default: fix.json); accepted
                   patches are written next to it as fix-<class>.patch

Works on a worktree of HEAD, so uncommitted changes are not fixed and never
touched. Refuses to run for pull request builds; run it on main or scheduled
builds only, because the fix.test_command of the configuration is executed.
Exit 0 when the command ran, even if every class was rejected; 2 on error.
`

// Deps are the injectable parts of the command.
type Deps struct {
	Getenv  func(string) string
	Environ func() []string
	Exec    Exec
	Scan    ScanFunc
	RuffExe func(ctx context.Context) (string, error)
	Classes []Class // default: ruff and npm-audit

	PR                PRFactory         // default: the real GitHub or Azure DevOps client
	AllowInsecureHTTP bool              // tests only: http:// API URLs
	AllowLocalRemote  bool              // tests only: file:// and path remotes, sent no credential
	LLMTransport      http.RoundTripper // tests only: trust a fake TLS endpoint
	TempDir           string            // tests only: parent of the worktree temp dir; default os.TempDir()
}

// Run is the command entry point.
func Run(args []string, stdout, stderr io.Writer) int {
	return RunWith(args, stdout, stderr, Deps{})
}

// Result statuses.
const (
	StatusAccepted = "accepted"
	StatusRejected = "rejected"
	StatusSkipped  = "skipped"
	StatusError    = "error"
	StatusPlanned  = "planned"
)

// Stats is the size of a patch.
type Stats struct {
	Files   int `json:"files"`
	Added   int `json:"added"`
	Deleted int `json:"deleted"`
}

// ClassResult is the outcome for one fix class.
type ClassResult struct {
	Class   string       `json:"class"`
	Status  string       `json:"status"`
	Reason  string       `json:"reason,omitempty"`
	Keys    []string     `json:"keys,omitempty"`  // finding keys targeted
	Fixed   []string     `json:"fixed,omitempty"` // keys confirmed gone (accepted only)
	Files   []string     `json:"files,omitempty"`
	Stats   *Stats       `json:"stats,omitempty"`
	Patch   string       `json:"patch,omitempty"`
	Tests   string       `json:"tests,omitempty"` // passed, skipped: no fix.test_command
	NewKeys []string     `json:"new_keys,omitempty"`
	PR      *PRResult    `json:"pr,omitempty"`          // with --open-pr, for accepted classes
	LLM     []LLMAttempt `json:"llm,omitempty"`         // audit of each llm request
	Skipped []LLMSkip    `json:"llm_skipped,omitempty"` // llm clusters given up on; their findings are not fixed
}

// Output is the JSON the command prints.
type Output struct {
	DryRun  bool          `json:"dry_run"`
	Classes []ClassResult `json:"classes"`
}

// RunWith is Run with injectable dependencies.
func RunWith(args []string, stdout, stderr io.Writer, d Deps) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var sarifPath, classesArg, configPath, root, out string
	var dry, openPR bool
	var platform, baseBranch, remote string
	fs.StringVar(&sarifPath, "sarif", "", "")
	fs.StringVar(&classesArg, "classes", "", "")
	fs.BoolVar(&dry, "dry-run", false, "")
	fs.StringVar(&configPath, "config", "", "")
	fs.StringVar(&root, "root", ".", "")
	fs.StringVar(&out, "out", "fix.json", "")
	fs.BoolVar(&openPR, "open-pr", false, "")
	fs.StringVar(&platform, "platform", "", "")
	fs.StringVar(&baseBranch, "base-branch", "", "")
	fs.StringVar(&remote, "remote", "origin", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "gatelo fix: "+format+"\n", a...)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "gatelo fix: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		fs.Usage()
		return 2
	}
	if sarifPath == "" || classesArg == "" {
		fmt.Fprintln(stderr, "gatelo fix: --sarif and --classes are required")
		fs.Usage()
		return 2
	}
	if openPR && dry {
		return fail("--open-pr and --dry-run cannot be combined")
	}
	if d.Getenv == nil {
		d.Getenv = os.Getenv
	}
	if err := reportcmd.RefusePullRequest(d.Getenv); err != nil {
		return fail("%v", err)
	}
	if d.Environ == nil {
		d.Environ = processEnviron
	}
	if d.Exec == nil {
		d.Exec = OSExec{}
	}
	if d.Scan == nil {
		d.Scan = func(ctx context.Context, names []string, root string) ([]model.Finding, error) {
			f, _, err := scancmd.RunPinned(ctx, names, root, stderr)
			return f, err
		}
	}
	if d.RuffExe == nil {
		d.RuffExe = func(ctx context.Context) (string, error) { return scancmd.PinnedExe(ctx, "ruff") }
	}
	if d.Classes == nil {
		d.Classes = []Class{ruffClass{}, npmClass{}}
	}

	absRoot, err := filepath.Abs(root)
	if err == nil {
		absRoot, err = filepath.EvalSymlinks(absRoot)
	}
	if err != nil {
		return fail("root: %v", err)
	}
	if st, err := os.Stat(absRoot); err != nil || !st.IsDir() {
		return fail("root %q is not a directory", root)
	}
	cfg, cfgRel, err := loadConfig(absRoot, configPath)
	if err != nil {
		return fail("config: %v", err)
	}
	findings, engines, err := readSARIF(sarifPath, cfg)
	if err != nil {
		return fail("%v", err)
	}
	fixed := map[string]bool{}
	if wantsClass(classesArg, "llm") && !slices.ContainsFunc(d.Classes, func(c Class) bool { return c.Name() == "llm" }) {
		lc, err := newLLMClass(cfg, d, cfgRel, scanEngines(engines), fixed, dry)
		if err != nil {
			return fail("%v", err)
		}
		d.Classes = append(append([]Class{}, d.Classes...), lc)
	}
	classes, err := pickClasses(classesArg, cfg.Fix.Classes, d.Classes)
	if err != nil {
		return fail("%v", err)
	}
	var prs *prSettings
	if openPR {
		kind, err := detectPlatform(platform, cfg.Tracker.Kind, d.Getenv)
		if err != nil {
			return fail("%v", err)
		}
		ev := map[string]string{}
		for id, e := range engines {
			ev[id] = e.Version
		}
		if prs, err = newPRSettings(kind, baseBranch, remote, d, ev); err != nil {
			return fail("%v", err)
		}
	}
	if !dry {
		if _, err := exec2(d).run(context.Background(), absRoot, "rev-parse", "--git-dir"); err != nil {
			return fail("root is not in a git repository: %v", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	r := &runner{d: d, cfg: cfg, root: absRoot, cfgRel: cfgRel, stderr: stderr,
		patchDir: filepath.Dir(out), engines: scanEngines(engines), pr: prs, fixed: fixed}
	res := Output{DryRun: dry, Classes: []ClassResult{}}
	code := 0
	for _, c := range classes {
		cr := r.fixClass(ctx, c, findings, dry)
		fmt.Fprintf(stderr, "gatelo fix: class %s: %s %s\n", cr.Class, cr.Status, cr.Reason)
		if cr.Status == StatusError || (cr.PR != nil && cr.PR.Status == PRFailed) {
			code = 2
		}
		if cr.PR != nil {
			fmt.Fprintf(stderr, "gatelo fix: class %s: pr %s %s %s\n", cr.Class, cr.PR.Status, cr.PR.URL, cr.PR.Reason)
		}
		res.Classes = append(res.Classes, cr)
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return fail("%v", err)
	}
	b = append(b, '\n')
	if _, err := stdout.Write(b); err != nil {
		return fail("%v", err)
	}
	if out != "" {
		if err := os.WriteFile(out, b, 0o600); err != nil {
			return fail("output: %v", err)
		}
	}
	return code
}

// exec2 builds the git helper for the command's Exec and environment.
func exec2(d Deps) git { return git{x: d.Exec, env: ScrubEnv(d.Environ())} }

func loadConfig(root, requested string) (*config.Config, string, error) {
	if requested == "" {
		cfg, err := config.Load(filepath.Join(root, "gatelo.yml"))
		if errors.Is(err, os.ErrNotExist) {
			return config.Default(), "", nil
		}
		return cfg, "gatelo.yml", err
	}
	p := requested
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	cfg, err := config.Load(p)
	rel, rerr := filepath.Rel(root, p)
	if rerr != nil || strings.HasPrefix(rel, "..") {
		rel = ""
	}
	return cfg, filepath.ToSlash(rel), err
}

// pickClasses resolves --classes against the known classes and the
// configuration's allowed list.
func pickClasses(arg string, allowed []string, known []Class) ([]Class, error) {
	var out []Class
	seen := map[string]bool{}
	for _, n := range strings.Split(arg, ",") {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		if secretClass(n) {
			return nil, fmt.Errorf("fix class %q: secret findings are never fixed or opened as a PR", n)
		}
		seen[n] = true
		i := slices.IndexFunc(known, func(c Class) bool { return c.Name() == n })
		if i < 0 {
			return nil, fmt.Errorf("unknown fix class %q", n)
		}
		if len(allowed) > 0 && !slices.Contains(allowed, n) {
			return nil, fmt.Errorf("fix class %q is not in fix.classes", n)
		}
		out = append(out, known[i])
	}
	if len(out) == 0 {
		return nil, errors.New("--classes names no class")
	}
	// llm is the fallback: it runs after every deterministic class.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name() != "llm" && out[j].Name() == "llm" })
	return out, nil
}

func wantsClass(arg, name string) bool {
	for _, n := range strings.Split(arg, ",") {
		if strings.TrimSpace(n) == name {
			return true
		}
	}
	return false
}

func readSARIF(p string, cfg *config.Config) ([]model.Finding, map[string]sarif.EngineRun, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, fmt.Errorf("SARIF %q: %w", p, err)
	}
	defer f.Close()
	res, err := sarif.Parse(f, sarif.Options{})
	if err != nil {
		return nil, nil, fmt.Errorf("SARIF %q: %w", p, err)
	}
	return dedup.Canonicalize(res.Findings, dedup.Map(cfg.CanonicalRules)), res.Engines, nil
}

// pinnedEngines are the engines gatelo can re-run.
var pinnedEngines = []string{"gitleaks", "ruff"}

// scanEngines are the engines to re-run to verify a ruff fix: ruff, and any
// other pinned engine the SARIF records as having run.
func scanEngines(recorded map[string]sarif.EngineRun) []string {
	out := []string{"ruff"}
	for _, e := range pinnedEngines {
		if _, ok := recorded[e]; ok && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	slices.Sort(out)
	return out
}
