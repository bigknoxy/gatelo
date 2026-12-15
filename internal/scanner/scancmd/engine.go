package scancmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gatelo"
	"gatelo/internal/scanner/engines"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/bandit"
	"gatelo/internal/scanner/runner/eslint"
	"gatelo/internal/scanner/runner/gitleaks"
	"gatelo/internal/scanner/runner/gosec"
	"gatelo/internal/scanner/runner/ruff"
	"gatelo/internal/scanner/runner/staticcheck"
)

// adapters lists the engines --engine accepts.
var adapters = []runner.Adapter{gitleaks.Adapter{}, ruff.Adapter{}, staticcheck.Adapter{}, gosec.Adapter{}, bandit.Adapter{}, eslint.Adapter{}}

// provision returns the verified install of an engine. On an error only Version
// may be set. It is a variable so tests can substitute a fake engine.
var provision = provisionPinned

// selectEngines returns the adapters for names. exclude is sources.exclude;
// the Go engines use it to skip excluded nested modules.
func selectEngines(names, exclude []string) ([]runner.Adapter, error) {
	var out []runner.Adapter
	seen := map[string]bool{}
	for _, n := range names {
		i := slices.IndexFunc(adapters, func(a runner.Adapter) bool { return a.Name() == n })
		if i < 0 {
			return nil, fmt.Errorf("unknown engine %q", n)
		}
		if !seen[n] {
			seen[n] = true
			a := adapters[i]
			switch a.(type) {
			case gosec.Adapter:
				a = gosec.Adapter{Exclude: exclude}
			case staticcheck.Adapter:
				a = staticcheck.Adapter{Exclude: exclude}
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// cacheDir is GATELO_CACHE_DIR when set, else the user cache directory.
func cacheDir() (string, error) {
	if d := os.Getenv("GATELO_CACHE_DIR"); d != "" {
		return filepath.Abs(d)
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no user cache directory (set GATELO_CACHE_DIR): %w", err)
	}
	return filepath.Join(d, "gatelo", "engines"), nil
}

func provisionPinned(ctx context.Context, name string) (engines.Provisioned, error) {
	var none engines.Provisioned
	lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{})
	if err != nil {
		return none, err
	}
	e := lock.Engine(name)
	if e == nil {
		return none, fmt.Errorf("%w: %s", engines.ErrEngineNotFound, name)
	}
	failed := engines.Provisioned{Version: e.Version} // for the failure report
	dir, err := cacheDir()
	if err != nil {
		return failed, err
	}
	m, err := engines.New(lock, engines.Options{CacheDir: dir})
	if err != nil {
		return failed, err
	}
	p, err := m.Provision(ctx, name)
	if err != nil {
		return failed, err
	}
	return p, nil
}

// launch turns a provisioned engine into the arguments of runner.Run. Only a
// script engine (Entry set) is launched through the runtime's interpreter; a
// native engine that requires a toolchain runs its own executable and only
// learns where the runtime is.
func launch(p engines.Provisioned) (string, runner.Options, error) {
	o := runner.Options{Version: p.Version, Runtimes: p.Runtimes}
	if p.EntryName != "" {
		// Embedded: the bytes come from this binary, not from the cache.
		file, content, ok := engines.EmbeddedEntry(p.EntryName)
		if !ok {
			return "", o, fmt.Errorf("embedded entry %q is not registered", p.EntryName)
		}
		o.Interpreter, o.InstallDir, o.EntryContent, o.EntryFile = p.Interpreter, p.Dir, content, file
		return p.Exe, o, nil
	}
	if p.Entry == "" {
		return p.Exe, o, nil
	}
	o.Interpreter, o.Entry, o.InstallDir = p.Interpreter, p.Entry, p.Dir
	return p.Exe, o, nil
}

// runEngines runs each engine in turn. An engine that is not applicable to the
// tree is skipped (never provisioned or run) and reported separately; it does
// not stop the scan. The results, of engines that ran and of not-applicable
// ones, are returned in the order of selected. It stops at the first engine that
// cannot be provisioned or does not finish with status ok, and returns false.
func runEngines(selected []runner.Adapter, root string, stderr io.Writer) ([]model.Finding, []runner.Result, bool) {
	if len(selected) == 0 {
		return nil, nil, true
	}
	// Engines run in their own process group, so an interrupt must be passed
	// on by cancelling the context.
	ctx, stop := signal.NotifyContext(context.Background(), cancelSignals...)
	defer stop()
	var findings []model.Finding
	var results []runner.Result
	for _, a := range selected {
		// Applicability is checked before provisioning, so a not-applicable
		// engine downloads and runs nothing.
		res, applicable := runner.CheckApplies(a, root)
		if !applicable {
			switch res.Status {
			case runner.StatusNotApplicable:
				// Non-fatal: skip this engine and continue with the next.
				fmt.Fprintf(stderr, "gatelo scan: engine %s not applicable: %s\n", res.Engine, res.Reason)
				results = append(results, res)
				continue
			default:
				// An applicability error is a failed engine, so the gate cannot
				// be trusted and the scan stops.
				fmt.Fprintf(stderr, "gatelo scan: engine %s %s: %s\n", res.Engine, res.Status, res.Reason)
				if tail := strings.TrimSpace(res.StderrTail); tail != "" {
					fmt.Fprintf(stderr, "gatelo scan: engine %s stderr (tail):\n%s\n", res.Engine, tail)
				}
				fmt.Fprintln(stderr, "gatelo scan: analysis incomplete; the quality gate was not evaluated")
				return nil, results, false
			}
		}
		start := time.Now()
		p, err := provision(ctx, a.Name())
		var exe string
		var opts runner.Options
		if err == nil {
			exe, opts, err = launch(p)
		}
		var r runner.Result
		if err != nil {
			r = runner.Result{Engine: a.Name(), Version: p.Version, Status: runner.StatusFailed, Duration: time.Since(start), Reason: "provisioning: " + err.Error()}
		} else {
			r = runner.Run(ctx, a, exe, root, opts)
		}
		v := r.Version
		if v == "" {
			v = "unknown"
		}
		for _, w := range r.Warnings {
			fmt.Fprintf(stderr, "gatelo scan: engine %s warning: %s\n", r.Engine, w)
		}
		fmt.Fprintf(stderr, "gatelo scan: engine %s version=%s status=%s findings=%d duration=%s\n", r.Engine, v, r.Status, len(r.Findings), r.Duration.Round(time.Millisecond))
		if r.Partial {
			fmt.Fprintf(stderr, "gatelo scan: engine %s analysis partial\n", r.Engine)
		}
		if r.Status != runner.StatusOK {
			fmt.Fprintf(stderr, "gatelo scan: engine %s %s: %s\n", r.Engine, r.Status, r.Reason)
			if tail := strings.TrimSpace(r.StderrTail); tail != "" {
				fmt.Fprintf(stderr, "gatelo scan: engine %s stderr (tail):\n%s\n", r.Engine, tail)
			}
			fmt.Fprintln(stderr, "gatelo scan: analysis incomplete; the quality gate was not evaluated")
			return nil, results, false
		}
		findings = append(findings, r.Findings...)
		results = append(results, r)
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "gatelo scan: analysis cancelled (%v); the quality gate was not evaluated\n", err)
		return nil, results, false
	}
	return findings, results, true
}
