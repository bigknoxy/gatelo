package execcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"

	"gatelo"
	"gatelo/internal/scanner/engines"
)

// TrustNotice is the precondition for believing anything gatelo exec records.
// The build runs repository code, which can forge its own evidence.
const TrustNotice = "TRUST: gatelo exec evidence is only trustworthy when the build runs in a trusted context " +
	"(protected-branch CI, no untrusted pull-request code)."

const usage = `usage: gatelo exec [--root DIR] [--out DIR] [--engine roslyn] [--sdk-analyzers] -- BUILD-COMMAND...

Runs your own build (for example: dotnet build) with Roslyn analyzers switched
on and their SARIF recorded, then verifies the evidence for gatelo scan.

  --root DIR         repository root (default ".")
  --out DIR          evidence directory; must not exist (default ROOT/.gatelo/exec)
  --engine roslyn    the only engine (default)
  --sdk-analyzers    use the analyzers bundled with the .NET SDK, not the pinned ones

Then: gatelo scan --local --exec-results DIR

` + TrustNotice + "\n"

// EngineName is the engine gatelo exec produces evidence for.
const EngineName = "roslyn"

// LockName is the lock-file entry for the pinned analyzers.
const LockName = "roslyn-analyzers"

// provisionAnalyzers returns the pinned analyzer assemblies and their version.
// It is a variable so tests need no network.
var provisionAnalyzers = provisionPinned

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

func provisionPinned(ctx context.Context) ([]string, string, error) {
	lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{})
	if err != nil {
		return nil, "", err
	}
	e := lock.Engine(LockName)
	if e == nil {
		return nil, "", fmt.Errorf("%w: %s", engines.ErrEngineNotFound, LockName)
	}
	dir, err := cacheDir()
	if err != nil {
		return nil, "", err
	}
	m, err := engines.New(lock, engines.Options{CacheDir: dir})
	if err != nil {
		return nil, "", err
	}
	p, err := m.Provision(ctx, LockName)
	if err != nil {
		return nil, "", err
	}
	main := p.Exe
	cs := filepath.Join(filepath.Dir(main), "cs", "Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll")
	for _, f := range []string{main, cs} {
		if _, err := os.Stat(f); err != nil {
			return nil, "", fmt.Errorf("pinned analyzer missing: %w", err)
		}
	}
	return []string{main, cs}, e.Version, nil
}

// Run is "gatelo exec". It returns the process exit code: 0 when verified
// evidence was written, 2 for everything else, including a failed build.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var root, out, engine string
	var sdk bool
	fs.StringVar(&root, "root", ".", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&engine, "engine", EngineName, "")
	fs.BoolVar(&sdk, "sdk-analyzers", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if engine != EngineName {
		fmt.Fprintf(stderr, "gatelo exec: unknown engine %q (only %q)\n", engine, EngineName)
		return 2
	}
	build := fs.Args()
	if len(build) == 0 {
		fmt.Fprintln(stderr, "gatelo exec: no build command; put it after --")
		fs.Usage()
		return 2
	}
	absRoot, err := filepath.Abs(root)
	if err == nil {
		absRoot, err = filepath.EvalSymlinks(absRoot)
	}
	if err != nil {
		fmt.Fprintf(stderr, "gatelo exec: root: %v\n", err)
		return 2
	}
	if st, err := os.Stat(absRoot); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "gatelo exec: root %q is not a directory\n", root)
		return 2
	}
	if out == "" {
		out = filepath.Join(absRoot, ".gatelo", "exec")
	} else if out, err = filepath.Abs(out); err != nil {
		fmt.Fprintf(stderr, "gatelo exec: out: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(ctx, cancelSignals...)
	defer stop()

	var analyzers []string
	version := "sdk"
	if !sdk {
		analyzers, version, err = provisionAnalyzers(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "gatelo exec: pinned analyzers: %v\n", err)
			return 2
		}
	}
	inj, err := Inject(InjectOptions{Root: absRoot, Out: out, Base: os.Environ(), AnalyzerPaths: analyzers})
	if err != nil {
		fmt.Fprintf(stderr, "gatelo exec: %v\n", err)
		return 2
	}
	defer inj.Cleanup()
	for _, w := range inj.Warnings {
		fmt.Fprintf(stderr, "gatelo exec: warning: %s\n", w)
	}
	fmt.Fprintln(stderr, "gatelo exec: warning: the build's own ErrorLog setting is replaced so the analyzer SARIF can be recorded")
	fmt.Fprintln(stderr, "gatelo exec: warning: the network is not blocked during the build (restore and analyzers may download)")

	var pins []string
	for _, a := range analyzers {
		data, err := os.ReadFile(a)
		if err != nil {
			fmt.Fprintf(stderr, "gatelo exec: pinned analyzers: %v\n", err)
			return 2
		}
		pins = append(pins, hashBytes(data))
	}
	// Staleness is judged against the same filesystem clock that stamps the SARIF.
	stamp := filepath.Join(out, "start")
	if err := writeNew(stamp, nil); err != nil {
		fmt.Fprintf(stderr, "gatelo exec: %v\n", err)
		return 2
	}
	st, err := os.Lstat(stamp)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo exec: %v\n", err)
		return 2
	}
	start := st.ModTime()
	cmd := exec.CommandContext(ctx, build[0], build[1:]...)
	cmd.Dir = absRoot
	cmd.Env = inj.Env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			fmt.Fprintf(stderr, "gatelo exec: cannot run %q: %v\n", build[0], err)
			return 2
		}
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "gatelo exec: cancelled (%v); no evidence collected\n", err)
		return 2
	}
	b, err := Collect(CollectOptions{Root: absRoot, Out: out, Start: start, BuildExit: code, SDKAnalyzers: sdk, AnalyzerVersion: version, PinnedSHA256: pins})
	if err != nil {
		if code != 0 {
			fmt.Fprintf(stderr, "gatelo exec: build %s exited %d; no evidence collected\n", strings.Join(build, " "), code)
		}
		fmt.Fprintf(stderr, "gatelo exec: %v\n", err)
		return 2
	}
	for _, n := range b.Notifications {
		fmt.Fprintf(stderr, "gatelo exec: warning: compiler notification: %s\n", n)
	}
	fmt.Fprintf(stderr, "gatelo exec: %d project(s), %d file(s) analysed, %d not in a built project\n",
		b.Projects, len(b.Analysed), len(b.Uncovered))
	fmt.Fprintf(stderr, "gatelo exec: %s\n", TrustNotice)
	fmt.Fprintf(stdout, "evidence: %s\n", out)
	return 0
}
