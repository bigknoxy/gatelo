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
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/coverage"
	"gatelo/internal/scanner/dedup"
	"gatelo/internal/scanner/execcmd"
	"gatelo/internal/scanner/gate"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/newcode"
	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/sarif"
)

const usage = `Usage: gatelo scan --local [options]

Options:
  --local             evaluate locally; server upload is not available yet
  --config FILE       configuration file (default: gatelo.yml when present)
  --sarif FILE        SARIF 2.1.0 input (repeatable)
  --allow-skipped-sarif  Allow SARIF imports with skipped failures
  --coverage FILE     coverage input, format auto-detected (repeatable)
  --engine NAME       run a pinned engine: gitleaks, ruff (repeatable);
                      roslyn needs gatelo exec evidence
  --exec-results DIR  import gatelo exec evidence as engine roslyn
                      (default: ROOT/.gatelo/exec when present)
  --base REF          calculate new code relative to REF
  --out FILE          write merged findings as SARIF 2.1.0
  --result FILE       write the gate result for gatelo decorate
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
	var local, allowSkippedSARIF bool
	var configPath, base, out, root, execResults, resultPath string
	var sarifPaths, coveragePaths, engineNames paths
	fs.BoolVar(&local, "local", false, "")
	fs.StringVar(&configPath, "config", "", "")
	fs.Var(&sarifPaths, "sarif", "")
	fs.BoolVar(&allowSkippedSARIF, "allow-skipped-sarif", false, "")
	fs.Var(&coveragePaths, "coverage", "")
	fs.Var(&engineNames, "engine", "")
	fs.StringVar(&execResults, "exec-results", "", "")
	fs.StringVar(&base, "base", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&root, "root", ".", "")
	fs.StringVar(&resultPath, "result", "", "")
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
	// roslyn is not a runnable adapter: it is imported from gatelo exec evidence.
	wantRoslyn := false
	var runnable paths
	for _, n := range engineNames {
		if n == execcmd.EngineName {
			wantRoslyn = true
		} else {
			runnable = append(runnable, n)
		}
	}
	// Validate engine names before the config loads; the adapters are built
	// again below with sources.exclude.
	if _, err := selectEngines(runnable, nil); err != nil {
		fmt.Fprintf(stderr, "gatelo scan: %v\n", err)
		fs.Usage()
		return 2
	}
	// Resolve symlinks once, here: applicability checks walk the root and
	// filepath.WalkDir does not descend into a symlink given as its root.
	absRoot, err := filepath.Abs(root)
	if err == nil {
		absRoot, err = filepath.EvalSymlinks(absRoot)
	}
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: root: %v\n", err)
		return 2
	}
	if st, err := os.Stat(absRoot); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "gatelo scan: root %q is not a directory\n", root)
		return 2
	}
	if resultPath != "" {
		resultPath = resolve(absRoot, resultPath)
		if err := removeStaleResult(resultPath); err != nil {
			fmt.Fprintf(stderr, "gatelo scan: result: %v\n", err)
			return 2
		}
	}
	// Read before anything else looks at the tree; "" when there is no commit.
	scanned, err := newcode.Head(absRoot)
	if err != nil {
		scanned = ""
	}
	cfg, err := loadConfig(absRoot, configPath)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: config: %v\n", err)
		return 2
	}
	// Names were validated above; rebuild with sources.exclude now it is known.
	selected, err := selectEngines(runnable, cfg.Exclude)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: %v\n", err)
		return 2
	}
	if len(sarifPaths) == 0 {
		sarifPaths = append(sarifPaths, cfg.Sarif...)
	}
	if len(coveragePaths) == 0 {
		coveragePaths = append(coveragePaths, cfg.Coverage...)
	}
	execDir := execEvidenceDir(absRoot, execResults, stderr)
	if wantRoslyn && execDir == "" {
		fmt.Fprintln(stderr, "gatelo scan: engine roslyn needs evidence: run gatelo exec -- <build> first, or pass --exec-results")
		return 2
	}
	if len(sarifPaths) == 0 && len(coveragePaths) == 0 && len(selected) == 0 && execDir == "" {
		fmt.Fprintln(stderr, "gatelo scan: nothing to analyse: provide --sarif, --coverage or --engine")
		return 2
	}
	if base == "" {
		base = cfg.NewBase
	}
	if len(sarifPaths) == 0 && len(selected) == 0 && execDir == "" {
		fmt.Fprintln(stderr, "gatelo scan: no SARIF input; nothing was analysed")
	}
	findings, sarifSkipped, err := importSARIF(absRoot, sarifPaths, allowSkippedSARIF)
	if err != nil {
		fmt.Fprintf(stderr, "gatelo scan: %v\n", err)
		return 2
	}
	for i, n := range sarifSkipped {
		if n > 0 {
			fmt.Fprintf(stderr, "gatelo scan: SARIF %q: skipped %d item(s)\n", sarifPaths[i], n)
		}
	}
	importedEngines := map[string]bool{}
	for i := range findings {
		importedEngines[findings[i].EngineID] = true
	}
	engineFindings, engineResults, ok := runEngines(selected, absRoot, stderr)
	if !ok {
		return 2 // an engine that did not complete must never reach the gate
	}
	findings = append(findings, engineFindings...)
	if execDir != "" {
		r, ok := ingestExec(absRoot, execDir, stderr)
		if !ok {
			return 2
		}
		findings = append(findings, r.Findings...)
		engineResults = append(engineResults, r)
	}
	findings = excludeFindings(findings, cfg.Exclude)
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
	cov = excludeCoverage(cov, cfg.Exclude)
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
		err = sarif.WriteRun(f, sarif.Tool{Name: "gatelo"}, findings, sarifCoverage(engineResults), sarifEngines(engineResults, dropped, importedEngines), sarif.MarkOldCode())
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
	printSummary(stdout, findings, cov, newLines, result, engineResults)
	if resultPath != "" {
		if err := writeResult(resultPath, gateResult(findings, result, unmovedHead(absRoot, scanned))); err != nil {
			fmt.Fprintf(stderr, "gatelo scan: result: %v\n", err)
			return 2
		}
	}
	if result.Status == gate.Failed {
		return 1
	}
	return 0
}

// excluded reports whether the repo-relative path matches a sources.exclude
// glob. Patterns were validated at load, so a match error cannot occur.
func excluded(patterns []string, p string) bool {
	for _, g := range patterns {
		if ok, _ := config.Match(g, p); ok {
			return true
		}
	}
	return false
}

// excludeFindings drops findings located in files matching sources.exclude.
func excludeFindings(findings []model.Finding, patterns []string) []model.Finding {
	if len(patterns) == 0 {
		return findings
	}
	kept := findings[:0:0]
	for _, f := range findings {
		if !excluded(patterns, f.Location.Path) {
			kept = append(kept, f)
		}
	}
	return kept
}

// excludeCoverage drops files matching sources.exclude from the coverage totals.
func excludeCoverage(cov model.Coverage, patterns []string) model.Coverage {
	if len(patterns) == 0 {
		return cov
	}
	for p := range cov {
		if excluded(patterns, p) {
			delete(cov, p)
		}
	}
	return cov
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

// importSARIF parses each SARIF file with invocations read. An unsuccessful
// invocation or error-level notification fails the import unless allowSkipped
// is set. A notification location outside the root is a parse error and always
// fails the import, even with allowSkipped.
func importSARIF(root string, paths []string, allowSkipped bool) ([]model.Finding, []int, error) {
	var findings []model.Finding
	skipped := make([]int, 0, len(paths))
	for _, p := range paths {
		f, err := os.Open(resolve(root, p))
		if err != nil {
			return nil, nil, fmt.Errorf("SARIF %q: %w", p, err)
		}
		result, parseErr := sarif.Parse(f, sarif.Options{Root: root, Invocations: true})
		closeErr := f.Close()
		if parseErr != nil {
			return nil, nil, fmt.Errorf("SARIF %q: %w", p, parseErr)
		}
		if closeErr != nil {
			return nil, nil, fmt.Errorf("SARIF %q: %w", p, closeErr)
		}
		if !allowSkipped {
			if result.RunCount == 0 {
				return nil, nil, fmt.Errorf("SARIF %q: contains no runs, so nothing was analysed (--allow-skipped-sarif accepts this)", p)
			}
			if result.ExternalResults {
				return nil, nil, fmt.Errorf("SARIF %q: refers to results in externalPropertyFileReferences, which are not imported (--allow-skipped-sarif accepts this)", p)
			}
			count := 0
			var first string
			for _, skip := range result.Skipped {
				if skip.Failure {
					if count == 0 {
						first = skip.Reason
					}
					count++
				}
			}
			if count > 0 {
				return nil, nil, fmt.Errorf("SARIF %q: skipped %d failure result(s), first: %s", p, count, first)
			}
			if err := invocationFailure(p, result); err != nil {
				return nil, nil, err
			}
		}
		findings = append(findings, result.Findings...)
		skipped = append(skipped, len(result.Skipped))
	}
	return findings, skipped, nil
}

// invocationFailure fails the import when the tool reported an unsuccessful
// execution or an error-level notification. Warning, note and none
// notifications never fail it.
func invocationFailure(p string, result *sarif.Result) error {
	var count int
	var first string
	for _, n := range result.Notifications {
		if n.Level != "error" {
			continue
		}
		if count == 0 {
			first = sanitizeText(n.Message)
		}
		count++
	}
	if !result.ExecutionFailed && count == 0 {
		return nil
	}
	detail := ""
	if count > 0 {
		detail = fmt.Sprintf(": %d error notification(s), first: %s", count, first)
	}
	return fmt.Errorf("SARIF %q: tool reported unsuccessful execution or error notifications, so the scan may be incomplete (--allow-skipped-sarif accepts this)%s", p, detail)
}

// sanitizeText strips control characters and caps s at 200 bytes, keeping
// UTF-8 intact, so engine-controlled text cannot drive the terminal.
func sanitizeText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		cut := 200
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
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

// hasCoverage reports whether an engine that ran said anything about the files
// it analysed or skipped.
func hasCoverage(r runner.Result) bool {
	return r.Status != runner.StatusNotApplicable && (r.Coverage.Known || len(r.Coverage.Skipped) > 0)
}

// sarifCoverage is the coverage of the engines that have any, for the SARIF
// output; nil when none has.
func sarifCoverage(engines []runner.Result) map[string]sarif.Coverage {
	var out map[string]sarif.Coverage
	for _, r := range engines {
		if !hasCoverage(r) {
			continue
		}
		if out == nil {
			out = map[string]sarif.Coverage{}
		}
		out[r.Engine] = sarif.Coverage{
			Known:           r.Coverage.Known,
			Analysed:        len(r.Coverage.Analysed),
			Skipped:         len(r.Coverage.Skipped),
			SkippedByReason: runner.SkippedByReason(r.Coverage.Skipped),
		}
	}
	return out
}

// sarifEngines records the version and completeness of each engine this scan
// ran. An engine is complete only when it finished with status ok, skipped no
// file, and none of its findings was dropped by deduplication, so the SARIF
// holds every finding it produced. --base does not matter: new-code filtering
// only marks findings (IsNewCode) and never removes them from the output.
// An engine that shares its ID with findings imported from a SARIF file is
// incomplete, since the import's completeness is unknown. Engines that were
// not applicable are not listed, so a reader treats them as incomplete.
func sarifEngines(engines []runner.Result, dropped []model.Finding, imported map[string]bool) map[string]sarif.EngineRun {
	lost := map[string]bool{}
	for _, f := range dropped {
		lost[f.EngineID] = true
	}
	var out map[string]sarif.EngineRun
	for _, r := range engines {
		if r.Status != runner.StatusOK {
			continue
		}
		if out == nil {
			out = map[string]sarif.EngineRun{}
		}
		out[r.Engine] = sarif.EngineRun{
			Version:  r.Version,
			Complete: !r.Partial && !lost[r.Engine] && !imported[r.Engine],
		}
	}
	return out
}

func printSummary(w io.Writer, findings []model.Finding, cov model.Coverage, newLines model.LineSet, result gate.Result, engines []runner.Result) {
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
	var notApplicable []string
	for _, r := range engines {
		if r.Status == runner.StatusNotApplicable {
			notApplicable = append(notApplicable, r.Engine)
			continue
		}
		if !hasCoverage(r) {
			continue
		}
		analysed, note := strconv.Itoa(len(r.Coverage.Analysed)), ""
		if !r.Coverage.Known {
			analysed, note = "?", " (analysed set unknown)"
		}
		fmt.Fprintf(w, "Coverage %s: %s analysed, %d skipped%s\n", r.Engine, analysed, len(r.Coverage.Skipped), note)
	}
	fmt.Fprintln(w, "Local quality gate is advisory.")
	// A not-applicable engine was never run, so it is listed on its own and is
	// never folded into the findings count as a clean run.
	if len(notApplicable) > 0 {
		fmt.Fprintf(w, "Not-applicable engines: %s\n", strings.Join(notApplicable, ", "))
	}
	fmt.Fprint(w, gate.Summary(result))
}
