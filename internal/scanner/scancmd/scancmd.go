// Package scancmd implements the local-only gatelo scan command.
package scancmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/coverage"
	"gatelo/internal/scanner/dedup"
	"gatelo/internal/scanner/gate"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/newcode"
	"gatelo/internal/scanner/sarif"
)

const usage = `Usage: gatelo scan --local [options]

Options:
  --local             evaluate locally; server upload is not available yet
  --config FILE       configuration file (default: gatelo.yml when present)
  --sarif FILE        SARIF 2.1.0 input (repeatable)
  --coverage FILE     coverage input, format auto-detected (repeatable)
  --engine NAME       run a pinned engine: gitleaks (repeatable)
  --base REF          calculate new code relative to REF
  --out FILE          write merged findings as SARIF 2.1.0
  --root DIR          repository root (default: current directory)
`

type paths []string

func (p *paths) String() string { return strings.Join(*p, ",") }
func (p *paths) Set(v string) error {
	if v == "" {
		return errors.New("path must not be empty")
	}
	*p = append(*p, v)
	return nil
}

// Run evaluates a local scan and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var local bool
	var configPath, base, out, root string
	var sarifPaths, coveragePaths, engineNames paths
	fs.BoolVar(&local, "local", false, "")
	fs.StringVar(&configPath, "config", "", "")
	fs.Var(&sarifPaths, "sarif", "")
	fs.Var(&coveragePaths, "coverage", "")
	fs.Var(&engineNames, "engine", "")
	fs.StringVar(&base, "base", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&root, "root", ".", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "gatelo scan: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		fs.Usage()
		return 2
	}
	if !local {
		fmt.Fprintln(stderr, "gatelo scan: server upload is not built yet; use --local")
		return 2
	}
	selected, err := selectEngines(engineNames)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: %v\n", err)
		fs.Usage()
		return 2
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: root: %v\n", err)
		return 2
	}
	if st, err := os.Stat(absRoot); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "gatelo scan: root %q is not a directory\n", root)
		return 2
	}
	cfg, err := loadConfig(absRoot, configPath)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: config: %v\n", err)
		return 2
	}
	if len(sarifPaths) == 0 {
		sarifPaths = append(sarifPaths, cfg.Sarif...)
	}
	if len(coveragePaths) == 0 {
		coveragePaths = append(coveragePaths, cfg.Coverage...)
	}
	if len(sarifPaths) == 0 && len(coveragePaths) == 0 && len(selected) == 0 {
		fmt.Fprintln(stderr, "gatelo scan: nothing to analyse: provide --sarif, --coverage or --engine")
		return 2
	}
	if base == "" {
		base = cfg.NewBase
	}
	if len(sarifPaths) == 0 && len(selected) == 0 {
		fmt.Fprintln(stderr, "gatelo scan: no SARIF input; nothing was analysed")
	}
	findings, sarifSkipped, err := importSARIF(absRoot, sarifPaths)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: %v\n", err)
		return 2
	}
	for i, n := range sarifSkipped {
		if n > 0 {
			fmt.Fprintf(stderr, "gatelo scan: SARIF %q: skipped %d item(s)\n", sarifPaths[i], n)
		}
	}
	engineFindings, ok := runEngines(selected, absRoot, stderr)
	if !ok {
		return 2 // an engine that did not complete must never reach the gate
	}
	findings = append(findings, engineFindings...)
	var newLines model.LineSet
	if base == "" {
		for i := range findings {
			findings[i].IsNewCode = true
		}
		fmt.Fprintln(stderr, "gatelo scan: no --base supplied; treating all findings as new code")
	} else {
		res, err := newcode.Compute(context.Background(), newcode.Options{Dir: absRoot, Base: base})
		if err != nil {
			fmt.Fprintf(stderr, "gatelo scan: new code: %v\n", err)
			return 2
		}
		newLines = rootRelativeLines(res.Prefix, res.Lines)
		for i := range findings {
			f := &findings[i]
			loc := f.Location
			_, known := res.KnownPaths[loc.Path]
			f.IsNewCode = !known || newLines.Intersects(loc.Path, loc.StartLine, loc.EndLine)
		}
	}
	findings = dedup.Canonicalize(findings, dedup.Map(cfg.CanonicalRules))
	findings, dropped := dedup.Dedup(findings, cfg.Precedence)
	if len(dropped) > 0 {
		fmt.Fprintf(stderr, "gatelo scan: deduplicated %d finding(s)\n", len(dropped))
	}
	cov, coverageSkipped, err := importCoverage(absRoot, coveragePaths)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: %v\n", err)
		return 2
	}
	for i, n := range coverageSkipped {
		if n > 0 {
			fmt.Fprintf(stderr, "gatelo scan: coverage %q: skipped %d item(s)\n", coveragePaths[i], n)
		}
	}
	if out != "" {
		outPath := resolve(absRoot, out)
		f, err := os.Create(outPath)
		if err != nil {
			fmt.Fprintf(stderr, "gatelo scan: output: %v\n", err)
			return 2
		}
		err = sarif.Write(f, sarif.Tool{Name: "gatelo"}, findings)
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			fmt.Fprintf(stderr, "gatelo scan: output: %v\n", err)
			return 2
		}
	}
	result := gate.Evaluate(cfg.Gate, gate.Input{Findings: findings, Coverage: cov, NewLines: newLines})
	printSummary(stdout, findings, cov, newLines, result)
	if result.Status == gate.Failed {
		return 1
	}
	return 0
}

// rootRelativeLines converts git-top-level paths to paths relative to root.
func rootRelativeLines(prefix string, lines model.LineSet) model.LineSet {
	if prefix == "" {
		return lines
	}
	out := model.LineSet{}
	for path, set := range lines {
		if strings.HasPrefix(path, prefix) {
			out[strings.TrimPrefix(path, prefix)] = set
		}
	}
	return out
}

func loadConfig(root, requested string) (*config.Config, error) {
	if requested == "" {
		path := filepath.Join(root, "gatelo.yml")
		cfg, err := config.Load(path)
		if errors.Is(err, os.ErrNotExist) {
			return config.Default(), nil
		}
		return cfg, err
	}
	return config.Load(resolve(root, requested))
}

func resolve(root, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
}

func importSARIF(root string, paths []string) ([]model.Finding, []int, error) {
	var findings []model.Finding
	skipped := make([]int, 0, len(paths))
	for _, p := range paths {
		f, err := os.Open(resolve(root, p))
		if err != nil {
			return nil, nil, fmt.Errorf("SARIF %q: %w", p, err)
		}
		result, parseErr := sarif.Parse(f, sarif.Options{Root: root})
		closeErr := f.Close()
		if parseErr != nil {
			return nil, nil, fmt.Errorf("SARIF %q: %w", p, parseErr)
		}
		if closeErr != nil {
			return nil, nil, fmt.Errorf("SARIF %q: %w", p, closeErr)
		}
		findings = append(findings, result.Findings...)
		skipped = append(skipped, len(result.Skipped))
	}
	return findings, skipped, nil
}

func importCoverage(root string, paths []string) (model.Coverage, []int, error) {
	if len(paths) == 0 {
		return nil, nil, nil
	}
	merged := model.Coverage{}
	skipped := make([]int, 0, len(paths))
	for _, p := range paths {
		report, err := coverage.ParseFile(resolve(root, p), coverage.Options{Root: root})
		if err != nil {
			return nil, nil, fmt.Errorf("coverage %q: %w", p, err)
		}
		coverage.Merge(merged, report.Coverage)
		skipped = append(skipped, len(report.Skipped))
	}
	return merged, skipped, nil
}

func printSummary(w io.Writer, findings []model.Finding, cov model.Coverage, newLines model.LineSet, result gate.Result) {
	counts := map[model.Severity]int{}
	newCount := 0
	suppressed := 0
	for _, f := range findings {
		if f.Suppressed != nil {
			suppressed++
			continue
		}
		counts[f.Severity]++
		if f.IsNewCode {
			newCount++
		}
	}
	fmt.Fprintf(w, "Findings: blocker=%d critical=%d major=%d minor=%d info=%d\n", counts[model.SeverityBlocker], counts[model.SeverityCritical], counts[model.SeverityMajor], counts[model.SeverityMinor], counts[model.SeverityInfo])
	fmt.Fprintf(w, "New-code findings: %d\n", newCount)
	if suppressed > 0 {
		fmt.Fprintf(w, "Suppressed findings: %d\n", suppressed)
	}
	if cov != nil && newLines != nil {
		t := coverage.Sum(cov, newLines)
		if t.Lines > 0 {
			fmt.Fprintf(w, "New-code coverage: %.1f%% (%d of %d lines)\n", float64(t.CoveredLines)*100/float64(t.Lines), t.CoveredLines, t.Lines)
		}
	}
	fmt.Fprintln(w, "Local quality gate is advisory.")
	fmt.Fprint(w, gate.Summary(result))
}
