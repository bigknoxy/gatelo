// Package eslint adapts ESLint to the engine runner.
package eslint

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

// Adapter runs ESLint over a directory tree through an embedded entry script.
//
// The analysed tree must not configure the scan. The entry builds its own flat
// configuration, ignores inline directives, never loads the tree's config or
// ignore files, and lints only the files Prepare recorded in the inventory.
// Validate then checks that ESLint reported exactly that set, with no fatal
// message, no suppressed message and no message without a rule.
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
func (Adapter) Name() string { return "eslint" }

// Argv builds the entry command line: entry, root, output file. The files to
// lint arrive on standard input (see StdinFile), never from disk.
func (Adapter) Argv(exe, root, out string) []string {
	dir := filepath.Dir(out)
	if _, err := os.Stat(filepath.Join(dir, inputName)); err != nil {
		// Argv cannot return an error. An empty argv[0] is refused by the runner
		// (it must be the engine entry) and cannot be executed, so the engine
		// never starts without its staged input.
		return []string{""}
	}
	return []string{exe, root, out}
}

// StdinFile names the staged input the runner opens as the entry's stdin.
func (Adapter) StdinFile() string { return inputName }

// RawPaths keeps a result's path literal: a file named a%20b.js is not a b.js.
func (Adapter) RawPaths() bool { return true }

// Succeeded accepts exit 0 only: the entry exits 0 whatever it finds.
func (Adapter) Succeeded(code int) bool { return code == 0 }

// Applies reports whether the tree holds any JS or TS file, including the ones
// that are skipped, so a run is never silently empty.
func (Adapter) Applies(root string) (bool, string, error) {
	inv, err := scan(root)
	if err != nil {
		return false, "", sanitizedError(err)
	}
	return len(inv.Analysed)+len(inv.Skipped)+len(inv.Symlinks) > 0, "", nil
}

// Prepare reads every analysed file through a root-anchored no-follow open and
// stages the bytes as the entry's input, so the entry never opens source from
// disk. It also writes the inventory Validate and Coverage read, and warns
// about symlinks, which are never followed.
func (Adapter) Prepare(root, dir string) ([]string, error) {
	inv, err := scan(root)
	if err != nil {
		return nil, sanitizedError(err)
	}
	if afterScan != nil {
		afterScan()
	}
	fr, err := runner.NewFileReader(root)
	if err != nil {
		return nil, sanitizedError(err)
	}
	defer fr.Close()
	type stagedFile struct {
		Path string `json:"path"`
		Text string `json:"text"`
	}
	staged := make([]stagedFile, 0, len(inv.Analysed))
	kept := inv.Analysed[:0:0]
	var total int64
	for _, rel := range inv.Analysed {
		data, info, err := fr.Read(rel, maxFileBytes)
		if errors.Is(err, runner.ErrTooLarge) {
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonTooLarge})
			delete(inv.IDs, rel)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading %q: %s", safeText(rel), safeText(err.Error()))
		}
		if want, ok := inv.IDs[rel]; ok {
			if got, ok := identityOf(info); !ok || got != want {
				return nil, fmt.Errorf("analysed file %q was replaced during the scan", safeText(rel))
			}
		}
		total += int64(len(data))
		if total > maxTotalBytes {
			return nil, fmt.Errorf("the tree holds more than %d bytes of source to analyse", maxTotalBytes)
		}
		kept = append(kept, rel)
		staged = append(staged, stagedFile{Path: rel, Text: string(data)})
	}
	inv.Analysed = kept
	input, err := json.Marshal(struct {
		Files []stagedFile `json:"files"`
	}{staged})
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, inputName), input, 0o600); err != nil {
		return nil, fmt.Errorf("writing the ESLint input: %s", safeText(err.Error()))
	}
	data, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, inventoryName), data, 0o600); err != nil {
		return nil, fmt.Errorf("writing the ESLint inventory: %s", safeText(err.Error()))
	}
	return linkWarnings(inv), nil
}

// linkWarnings reports the symlinks that were not analysed, one warning with a
// count and the first names.
func linkWarnings(inv inventory) []string {
	links := append(append([]string{}, inv.Symlinks...), inv.DirLinks...)
	if len(links) == 0 {
		return nil
	}
	sort.Strings(links)
	return []string{fmt.Sprintf("eslint: %d symlinks were not analysed (links are never followed): %s", len(links), clipList(links))}
}

// Convert turns ESLint's JSON into SARIF.
func (Adapter) Convert(raw []byte, root string) ([]byte, error) {
	inv, err := scan(root)
	if err != nil {
		return nil, sanitizedError(err)
	}
	analysed := make(map[string]bool, len(inv.Analysed))
	for _, a := range inv.Analysed {
		analysed[a] = true
	}
	out, err := Convert(raw, root, analysed)
	return out, sanitizedError(err)
}

// CheckStderrLine fails on any output, a blank line included: the entry writes
// nothing to stderr on a good run.
func (Adapter) CheckStderrLine(line string) error {
	return errors.New("eslint wrote to stderr: " + clip(line))
}

// reportResult is the subset of one ESLint result that Validate reads.
type reportResult struct {
	FilePath string `json:"filePath"`
	Messages []struct {
		RuleID json.RawMessage `json:"ruleId"`
		Fatal  bool            `json:"fatal"`
	} `json:"messages"`
	Suppressed json.RawMessage `json:"suppressedMessages"`
}

// Validate checks ESLint's report against the inventory.
func (Adapter) Validate(v runner.Validation) ([]string, error) {
	inv, err := readInventory(v.Dir)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(v.Dir, resultName))
	if err != nil {
		return nil, fmt.Errorf("reading the ESLint result: %s", safeText(err.Error()))
	}
	if err := checkReport(raw); err != nil {
		return nil, fmt.Errorf("the ESLint result is malformed: %s", err)
	}
	var results []reportResult
	if err := json.Unmarshal(raw, &results); err != nil {
		return nil, fmt.Errorf("parsing the ESLint result: %s", safeText(err.Error()))
	}
	if err := recheck(v.Root, inv); err != nil {
		return nil, err
	}
	got := make(map[string]bool, len(results))
	for _, r := range results {
		rel, err := relativeResult(v.Root, r.FilePath)
		if err != nil {
			return nil, err
		}
		if got[rel] {
			return nil, fmt.Errorf("eslint reported %q twice", clip(rel))
		}
		got[rel] = true
		if string(r.Suppressed) != "[]" && !isEmptyArray(r.Suppressed) {
			return nil, fmt.Errorf("eslint suppressed messages for %q, or did not report suppressions; inline directives must not apply", clip(rel))
		}
		for _, m := range r.Messages {
			if m.Fatal {
				return nil, fmt.Errorf("eslint could not parse %q", clip(rel))
			}
			if len(m.RuleID) == 0 || string(m.RuleID) == "null" {
				return nil, fmt.Errorf("eslint reported a message without a rule for %q", clip(rel))
			}
		}
	}
	want := make(map[string]bool, len(inv.Analysed))
	for _, a := range inv.Analysed {
		want[a] = true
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
		return nil, fmt.Errorf("eslint results differ from the analysed set: missing %s; extra %s",
			clipList(missing), clipList(extra))
	}
	return nil, nil
}

// isEmptyArray reports a JSON array with no elements, whatever its spacing.
func isEmptyArray(b json.RawMessage) bool {
	var a []json.RawMessage
	return len(b) > 0 && json.Unmarshal(b, &a) == nil && a != nil && len(a) == 0
}

// relativeResult turns a result's filePath, absolute under root or already
// relative, into a clean slash path inside root.
func relativeResult(root, p string) (string, error) {
	rel := p
	if filepath.IsAbs(p) {
		r, err := filepath.Rel(root, p)
		if err != nil {
			return "", fmt.Errorf("eslint result path %q is outside the tree", clip(p))
		}
		rel = r
	}
	rel = path.Clean(filepath.ToSlash(rel))
	if rel == ".." || strings.HasPrefix(rel, "../") || path.IsAbs(rel) || rel == "." {
		return "", fmt.Errorf("eslint result path %q is outside the tree", clip(p))
	}
	return rel, nil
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

// clip bounds untrusted text for error messages.
func clip(s string) string { return safeText(s) }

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

// entryFile is the embedded entry's file name; it must be .cjs because the
// bootstrap confines CommonJS resolution only.
const entryFile = "eslint-entry.cjs"

//go:embed eslint-entry.cjs
var entryScript []byte

// The entry script of the engine's file set ("embedded:eslint-entry.cjs" in
// engines.lock). The lock names it; nothing is downloaded for it.
func init() {
	engines.RegisterEmbeddedEntry("eslint-entry.cjs", entryFile, entryScript)
}
