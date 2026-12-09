// Package roslyn adapts the Roslyn analyzer evidence that "gatelo exec"
// collects to the engine runner. There is no process to run: the analyzers
// ran inside the user's own build, and runner.Ingest feeds the merged SARIF
// through the same validation, coverage and severity steps as an engine run.
package roslyn

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gatelo/internal/scanner/execcmd"
	"gatelo/internal/scanner/runner"
)

// SkipNotInBuiltProject is the coverage reason for a C# file that no compiled
// project listed, so the analyzers never saw it.
const SkipNotInBuiltProject = "not-in-built-project"

// Adapter ingests the output of "gatelo exec". It reads the bundle once, so
// every check and the coverage come from the same bytes; use one per ingest.
type Adapter struct{ bundle *execcmd.Bundle }

var (
	_ runner.Adapter          = (*Adapter)(nil)
	_ runner.SARIFVerifier    = (*Adapter)(nil)
	_ runner.Validator        = (*Adapter)(nil)
	_ runner.CoverageReporter = (*Adapter)(nil)
)

// Name is the engine's name in results and messages.
func (*Adapter) Name() string { return "roslyn" }

// Argv is never used: evidence is ingested, not run.
func (*Adapter) Argv(exe, _, _ string) []string { return []string{exe} }

// Succeeded is never consulted for ingested evidence.
func (*Adapter) Succeeded(code int) bool { return code == 0 }

func (a *Adapter) load(dir string) (*execcmd.Bundle, error) {
	if a.bundle != nil {
		return a.bundle, nil
	}
	data, err := execcmd.ReadEvidence(filepath.Join(dir, "bundle.json"))
	if err != nil {
		return nil, fmt.Errorf("exec bundle: %w", err)
	}
	var b execcmd.Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("exec bundle does not parse: %w", err)
	}
	if b.Version != execcmd.BundleVersion {
		return nil, fmt.Errorf("exec bundle version %d is not supported (want %d); run gatelo exec again", b.Version, execcmd.BundleVersion)
	}
	a.bundle = &b
	return a.bundle, nil
}

// VerifySARIF requires the bytes about to be parsed to be the ones gatelo exec
// wrote.
func (a *Adapter) VerifySARIF(dir string, data []byte) error {
	b, err := a.load(dir)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != b.SARIFSHA256 {
		return errors.New("merged.sarif does not match the bundle (changed after gatelo exec wrote it)")
	}
	return nil
}

// Validate re-checks the evidence against the checkout: it must have been made
// with this gatelo's injected build files, from exactly these C# sources and
// analyzer configuration files.
func (a *Adapter) Validate(v runner.Validation) ([]string, error) {
	if err := checkDir(v.Root, v.Dir); err != nil {
		return nil, err
	}
	b, err := a.load(v.Dir)
	if err != nil {
		return nil, err
	}
	if d := execcmd.InjectionDigest(); d == "" || b.InjectionSHA256 != d {
		return nil, errors.New("evidence was made with different injected build files than this gatelo uses; run gatelo exec again")
	}
	if err := checkSources(v.Root, b); err != nil {
		return nil, err
	}
	if err := checkConfigs(v.Root, b); err != nil {
		return nil, err
	}
	var w []string
	if b.SuppressedCount > 0 {
		w = append(w, fmt.Sprintf("%d suppressed finding(s) recorded; suppression is ignored", b.SuppressedCount))
	}
	var reasons []string
	for r, n := range b.Dropped {
		reasons = append(reasons, fmt.Sprintf("%s=%d", r, n))
	}
	sort.Strings(reasons)
	if len(reasons) > 0 {
		w = append(w, "results or locations dropped: "+strings.Join(reasons, ", "))
	}
	for _, n := range b.Notifications {
		w = append(w, "compiler notification: "+n)
	}
	if len(b.RepoNoWarn) > 0 {
		w = append(w, "repository NoWarn ignored for this analysis: "+strings.Join(b.RepoNoWarn, ","))
	}
	if b.SDKAnalyzers {
		w = append(w, "analysed with the SDK-bundled analyzers, not the pinned ones")
	}
	return w, nil
}

// checkDir refuses a symlinked evidence directory, including any symlinked
// directory between the repository root and it.
func checkDir(root, dir string) error {
	if err := execcmd.CheckEvidenceDir(dir); err != nil {
		return err
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		return err
	}
	var below []string
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		if st, err := os.Stat(p); err == nil && os.SameFile(st, rootInfo) {
			break
		}
		if filepath.Dir(p) == p {
			return nil // outside the repository: only dir itself is checked
		}
		below = append(below, p)
	}
	for _, p := range below {
		if err := execcmd.CheckEvidenceDir(p); err != nil {
			return err
		}
	}
	return nil
}

func checkSources(root string, b *execcmd.Bundle) error {
	inv, err := execcmd.Inventory(root)
	if err != nil {
		return err
	}
	now, err := execcmd.HashSources(root, inv)
	if err != nil {
		return err
	}
	for _, f := range inv {
		switch want, ok := b.Sources[f]; {
		case !ok:
			return fmt.Errorf("new C# source added since the build: %s (run gatelo exec again)", f)
		case want != now[f]:
			return fmt.Errorf("source %s changed since the build (run gatelo exec again)", f)
		}
	}
	for f := range b.Sources {
		if _, ok := now[f]; !ok {
			return fmt.Errorf("source %s from the build no longer exists", f)
		}
	}
	// Coverage must account for each of those sources exactly once.
	listed := slices.Concat(b.Analysed, b.Uncovered)
	slices.Sort(listed)
	slices.Sort(inv)
	if !slices.Equal(listed, inv) {
		return errors.New("the bundle's coverage lists do not match its sources")
	}
	return nil
}

func checkConfigs(root string, b *execcmd.Bundle) error {
	found, err := execcmd.ConfigFiles(root)
	if err != nil {
		return err
	}
	for _, f := range found {
		if _, ok := b.Configs[f]; !ok {
			return fmt.Errorf("analyzer configuration added since the build: %s (run gatelo exec again)", f)
		}
	}
	for f, want := range b.Configs {
		now, err := execcmd.HashSources(root, []string{f})
		if err != nil {
			return fmt.Errorf("analyzer configuration: %w", err)
		}
		if now[f] != want {
			return fmt.Errorf("analyzer configuration %s changed since the build (run gatelo exec again)", f)
		}
	}
	return nil
}

// Coverage reports the compiled files as analysed and every other C# file as
// skipped, so a partial build never passes as a complete one.
func (a *Adapter) Coverage(v runner.Validation) (runner.Coverage, error) {
	b, err := a.load(v.Dir)
	if err != nil {
		return runner.Coverage{}, err
	}
	cov := runner.Coverage{Known: true, Analysed: append([]string{}, b.Analysed...)}
	for _, f := range b.Uncovered {
		cov.Skipped = append(cov.Skipped, runner.SkippedFile{Path: f, Reason: SkipNotInBuiltProject})
	}
	return cov, nil
}
