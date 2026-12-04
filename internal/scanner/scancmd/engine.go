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
	"gatelo/internal/scanner/runner/gitleaks"
)

// adapters lists the engines --engine accepts.
var adapters = []runner.Adapter{gitleaks.Adapter{}}

// provision returns the verified executable and pinned version of an engine.
// It is a variable so tests can substitute a fake engine.
var provision = provisionPinned

func selectEngines(names []string) ([]runner.Adapter, error) {
	var out []runner.Adapter
	seen := map[string]bool{}
	for _, n := range names {
		i := slices.IndexFunc(adapters, func(a runner.Adapter) bool { return a.Name() == n })
		if i < 0 {
			return nil, fmt.Errorf("unknown engine %q", n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, adapters[i])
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

func provisionPinned(ctx context.Context, name string) (string, string, error) {
	lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{})
	if err != nil {
		return "", "", err
	}
	e := lock.Engine(name)
	if e == nil {
		return "", "", fmt.Errorf("%w: %s", engines.ErrEngineNotFound, name)
	}
	dir, err := cacheDir()
	if err != nil {
		return "", e.Version, err
	}
	m, err := engines.New(lock, engines.Options{CacheDir: dir})
	if err != nil {
		return "", e.Version, err
	}
	exe, err := m.Ensure(ctx, name)
	return exe, e.Version, err
}

// runEngines runs each engine in turn. It stops at the first engine that
// cannot be provisioned or does not finish with status ok, and returns false.
func runEngines(selected []runner.Adapter, root string, stderr io.Writer) ([]model.Finding, bool) {
	if len(selected) == 0 {
		return nil, true
	}
	// Engines run in their own process group, so an interrupt must be passed
	// on by cancelling the context.
	ctx, stop := signal.NotifyContext(context.Background(), cancelSignals...)
	defer stop()
	var findings []model.Finding
	for _, a := range selected {
		start := time.Now()
		exe, version, err := provision(ctx, a.Name())
		var r runner.Result
		if err != nil {
			r = runner.Result{Engine: a.Name(), Version: version, Status: runner.StatusFailed, Duration: time.Since(start), Reason: "provisioning: " + err.Error()}
		} else {
			r = runner.Run(ctx, a, exe, root, runner.Options{Version: version})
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
			return nil, false
		}
		findings = append(findings, r.Findings...)
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "gatelo scan: analysis cancelled (%v); the quality gate was not evaluated\n", err)
		return nil, false
	}
	return findings, true
}
