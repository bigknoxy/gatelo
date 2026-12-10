// Package decorate turns the output of "gatelo scan --local" into pull request
// decoration. Everything it reads is untrusted.
package decorate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"gatelo/internal/scanner/gateresult"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

// Report is what gets shown on a pull request.
type Report struct {
	Gate gateresult.Result
	// Findings are the unsuppressed findings in new code.
	Findings []model.Finding
	// Counts totals Findings by severity; SecurityCounts only the security
	// relevant ones.
	Counts, SecurityCounts map[model.Severity]int
}

// Load reads the merged SARIF and the gate result that scan wrote. Anything
// that cannot be read completely is an error: a partial report could hide a
// finding.
func Load(sarifPath, resultPath string) (*Report, error) {
	var res gateresult.Result
	err := readFile(resultPath, func(r io.Reader) (err error) {
		res, err = gateresult.Decode(r)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("gate result: %w", err)
	}
	var parsed *sarif.Result
	err = readFile(sarifPath, func(r io.Reader) (err error) {
		parsed, err = sarif.Parse(r, sarif.Options{})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("SARIF: %w", err)
	}
	if parsed.RunCount == 0 || parsed.ExternalResults {
		return nil, errors.New("SARIF: no runs, or results kept in external files")
	}
	if n := len(parsed.Skipped); n > 0 {
		return nil, fmt.Errorf("SARIF: %d result(s) could not be read", n)
	}
	var findings []model.Finding
	for i, f := range parsed.Findings {
		if f.Suppressed != nil || !isNewCode(parsed.Origins[i]) {
			continue
		}
		f.IsNewCode = true
		findings = append(findings, f)
	}
	r := newReport(findings)
	r.Gate = res
	return r, nil
}

func readFile(path string, read func(io.Reader) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return read(f)
}

// isNewCode is false only when scan marked the result as outside new code.
func isNewCode(o sarif.Origin) bool {
	var v string
	raw, ok := o.Properties["gatelo/newCode"]
	return !ok || json.Unmarshal(raw, &v) != nil || v != "false"
}

func newReport(findings []model.Finding) *Report {
	r := &Report{
		Findings:       findings,
		Counts:         map[model.Severity]int{},
		SecurityCounts: map[model.Severity]int{},
	}
	for _, f := range findings {
		r.Counts[f.Severity]++
		if f.IsSecurity() {
			r.SecurityCounts[f.Severity]++
		}
	}
	return r
}
