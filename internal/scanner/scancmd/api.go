package scancmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
)

// RunPinned runs the named pinned engines (gitleaks, ruff) against root, as
// gatelo scan --engine does, and returns their findings and results. It fails
// unless every engine that applies finished with status ok. Engines that are
// not applicable are reported in the results, not as an error. It is the
// programmatic entry point for commands that must re-run the engines that
// produced a SARIF file (gatelo fix).
func RunPinned(ctx context.Context, names []string, root string, stderr io.Writer) ([]model.Finding, []runner.Result, error) {
	selected, err := selectEngines(names, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	findings, results, ok := runEngines(selected, root, stderr)
	if !ok {
		return nil, results, errors.New("an engine did not complete")
	}
	return findings, results, nil
}

// PinnedExe provisions the verified pinned native engine name and returns the
// path of its executable. It fails for a script engine, which has no
// executable of its own.
func PinnedExe(ctx context.Context, name string) (string, error) {
	p, err := provision(ctx, name)
	if err != nil {
		return "", fmt.Errorf("provisioning %s: %w", name, err)
	}
	if p.Entry != "" {
		return "", fmt.Errorf("engine %s is a script engine and has no executable", name)
	}
	return p.Exe, nil
}
