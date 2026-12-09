// Package bandit adapts Bandit to the engine runner.
package bandit

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gatelo/internal/scanner/engines"
	"gatelo/internal/scanner/runner"
)

// Adapter runs "bandit" over a directory tree. The flags match the version
// pinned in engines.lock and must be rechecked on a bump.
//
// The analysed tree must not configure the scan. Argv passes --ini pointing at
// an empty configuration that Prepare writes, so no .bandit file or
// pyproject.toml in the tree applies; --ignore-nosec ignores "# nosec"
// comments; and -x replaces Bandit's default exclusions with the same list, so
// Bandit analyses every *.py file except the ones Prepare records as skipped.
// Validate then checks that Bandit's metrics cover exactly the analysed set.
type Adapter struct{}

var (
	_ runner.Adapter          = Adapter{}
	_ runner.Applicability    = Adapter{}
	_ runner.Preparer         = Adapter{}
	_ runner.StderrChecker    = Adapter{}
	_ runner.Validator        = Adapter{}
	_ runner.CoverageReporter = Adapter{}
	_ runner.OutputConverter  = Adapter{}
)

// Name is the engine's name in results and messages.
func (Adapter) Name() string { return "bandit" }

// Argv builds the Bandit command line. Bandit writes JSON to out.
func (Adapter) Argv(exe, root, out string) []string {
	excl := make([]string, 0, len(defaultExclude)+8)
	excl = append(excl, defaultExclude...)
	links, err := symlinkEntries(filepath.Dir(out))
	if err != nil {
		// Argv cannot return an error. An empty argv[0] is refused by the runner
		// (it must be the engine entry) and cannot be executed, so the engine
		// never starts without its symlink exclusions.
		return []string{""}
	}
	excl = append(excl, links...)
	return []string{
		exe,
		"-r", ".",
		"-f", "json",
		"-o", out,
		"--ignore-nosec",
		"--ini", filepath.Join(filepath.Dir(out), iniName),
		"-x", strings.Join(excl, ","),
	}
}

// Succeeded accepts exit 0 (no issues) and 1 (issues found). Bandit exits 2 on
// usage errors, and 3 or higher on internal failures.
func (Adapter) Succeeded(code int) bool { return code == 0 || code == 1 }

// Applies reports whether the tree holds any Python file Bandit could see,
// including the ones it skips, so a run is never silently empty.
func (Adapter) Applies(root string) (bool, string, error) {
	inv, err := scan(root)
	if err != nil {
		return false, "", sanitizedError(err)
	}
	return len(inv.Analysed)+len(inv.Skipped)+len(inv.Symlinks) > 0, "", nil
}

// Prepare writes the inventory Validate and Coverage read, and the empty
// configuration Argv names with --ini.
func (Adapter) Prepare(root, dir string) ([]string, error) {
	inv, err := scan(root)
	if err != nil {
		return nil, sanitizedError(err)
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, inventoryName), data, 0o600); err != nil {
		return nil, fmt.Errorf("writing the Bandit inventory: %s", safeText(err.Error()))
	}
	if err := os.WriteFile(filepath.Join(dir, iniName), []byte("[bandit]\n"), 0o600); err != nil {
		return nil, fmt.Errorf("writing the Bandit configuration: %s", safeText(err.Error()))
	}
	return nil, nil
}

// Convert turns Bandit's JSON into SARIF.
func (Adapter) Convert(raw []byte, root string) ([]byte, error) {
	inv, err := scan(root)
	if err != nil {
		return nil, sanitizedError(err)
	}
	out, err := convertJSON(raw, root, inv.Analysed)
	return out, sanitizedError(err)
}

// CheckStderrLine fails on any WARNING, ERROR or CRITICAL line from any Bandit
// module. A test plugin that crashes on a file is logged by the tester as an
// ERROR and leaves the file in the metrics, so only the log shows that its
// findings are missing. No message is known to be benign, so there is no
// allowlist.
//
// Log lines have the form "[module]\tLEVEL\tmessage".
func (Adapter) CheckStderrLine(line string) error {
	_, rest, ok := strings.Cut(line, "\t")
	if !ok {
		return nil
	}
	level, _, _ := strings.Cut(rest, "\t")
	switch level {
	case "WARNING", "ERROR", "CRITICAL":
		return errors.New("bandit could not process part of the tree: " + clip(line))
	}
	return nil
}

// resultDoc is the subset of Bandit's JSON report that Validate reads.
type resultDoc struct {
	Errors []struct {
		Filename string `json:"filename"`
	} `json:"errors"`
	Metrics map[string]metric `json:"metrics"`
}

// metric holds the counters Validate reads. Pointers distinguish a missing
// counter from zero; a missing counter fails the run.
type metric struct {
	Nosec        *int `json:"nosec"`
	SkippedTests *int `json:"skipped_tests"`
}

// Validate checks Bandit's report against the inventory. It fails when Bandit
// reported an error for any file, when a nosec or skipped test was counted, or
// when the metrics file set differs from the analysed set.
func (Adapter) Validate(v runner.Validation) ([]string, error) {
	inv, err := readInventory(v.Dir)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(v.Dir, resultName))
	if err != nil {
		return nil, fmt.Errorf("reading the Bandit result: %s", safeText(err.Error()))
	}
	var doc resultDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsing the Bandit result: %w", err)
	}
	if len(doc.Errors) > 0 {
		names := make([]string, 0, len(doc.Errors))
		for _, e := range doc.Errors {
			names = append(names, clip(e.Filename))
		}
		return nil, fmt.Errorf("bandit could not analyse %d file(s): %s", len(names), strings.Join(names, ", "))
	}
	totals, ok := doc.Metrics["_totals"]
	if !ok {
		return nil, errors.New("bandit result has no _totals metrics")
	}
	if totals.Nosec == nil || *totals.Nosec != 0 {
		return nil, errors.New("bandit result has nosec counts or no nosec total; --ignore-nosec must leave none")
	}
	if totals.SkippedTests == nil || *totals.SkippedTests != 0 {
		return nil, errors.New("bandit skipped tests or reported no skipped total; every test must run")
	}

	if err := recheck(v.Root, inv); err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(inv.Analysed))
	for _, a := range inv.Analysed {
		want[a] = true
	}
	got := make(map[string]bool, len(doc.Metrics))
	for k := range doc.Metrics {
		if k == "_totals" {
			continue
		}
		got[path.Clean(filepath.ToSlash(strings.TrimPrefix(k, "./")))] = true
	}
	var missing, extra []string
	for a := range want {
		if !got[a] {
			missing = append(missing, a)
		}
	}
	for g := range got {
		if !want[g] {
			extra = append(extra, g)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		sort.Strings(missing)
		sort.Strings(extra)
		return nil, fmt.Errorf("bandit metrics differ from the analysed set: missing %s; extra %s",
			clipList(missing), clipList(extra))
	}
	return nil, nil
}

// Coverage reports the inventory Prepare recorded.
func (Adapter) Coverage(v runner.Validation) (runner.Coverage, error) {
	inv, err := readInventory(v.Dir)
	if err != nil {
		return runner.Coverage{}, err
	}
	if err := recheck(v.Root, inv); err != nil {
		return runner.Coverage{}, err
	}
	analysed := make([]string, len(inv.Analysed))
	copy(analysed, inv.Analysed)
	skipped := make([]runner.SkippedFile, len(inv.Skipped))
	for i, s := range inv.Skipped {
		skipped[i] = runner.SkippedFile{Path: s.Path, Reason: safeText(s.Reason)}
	}
	return runner.Coverage{Known: true, Analysed: analysed, Skipped: skipped}, nil
}

// clip bounds untrusted text to 200 runes for error messages.
func clip(s string) string {
	return safeText(s)
}

// clipList joins at most 5 names, each clipped.
func clipList(names []string) string {
	const max = 5
	shown := make([]string, 0, max)
	for i, n := range names {
		if i == max {
			break
		}
		shown = append(shown, clip(n))
	}
	out := strings.Join(shown, ", ")
	if len(names) > max {
		out += fmt.Sprintf(" (and %d more)", len(names)-max)
	}
	if out == "" {
		return "none"
	}
	return out
}

//go:embed entry.py
var entryScript []byte

// The entry script of the engine's file set ("embedded:bandit-entry.py" in
// engines.lock). The lock names it; nothing is downloaded for it.
func init() {
	engines.RegisterEmbeddedEntry("bandit-entry.py", "entry.py", entryScript)
}
