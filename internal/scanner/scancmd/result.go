package scancmd

import (
	"os"
	"path/filepath"

	"gatelo/internal/scanner/gate"
	"gatelo/internal/scanner/gateresult"
	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/newcode"
	"gatelo/internal/version"
)

// removeStaleResult deletes an earlier gate result at path, so that a scan
// which fails leaves no verdict behind. A file that is not a gate result is
// left alone.
func removeStaleResult(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return nil // nothing readable there; writing it will report problems
	}
	_, decodeErr := gateresult.Decode(f)
	if err := f.Close(); err != nil || decodeErr != nil {
		return err
	}
	return os.Remove(path)
}

// unmovedHead returns scanned if HEAD of root still names it, so that a result
// never names a commit the checkout left while it was being scanned.
func unmovedHead(root, scanned string) string {
	if head, err := newcode.Head(root); err != nil || head != scanned {
		return ""
	}
	return scanned
}

func gateResult(findings []model.Finding, result gate.Result, headSHA string) gateresult.Result {
	r := gateresult.Result{
		Schema:     gateresult.Schema,
		Status:     result.Status,
		Conditions: make([]gateresult.Condition, 0, len(result.Conditions)),
		HeadSHA:    headSHA,
		Version:    version.Version,
		Counts:     gateresult.Counts{Findings: len(findings)},
	}
	for _, c := range result.Conditions {
		r.Conditions = append(r.Conditions, gateresult.Condition{
			Metric:      c.Condition.Metric,
			MinSeverity: c.Condition.MinSeverity,
			Op:          c.Condition.Op,
			Threshold:   c.Condition.Threshold,
			Value:       c.Value,
			Status:      c.Status,
			Detail:      c.Detail,
		})
	}
	for _, f := range findings {
		switch {
		case f.Suppressed != nil:
			r.Counts.Suppressed++
		case f.IsNewCode:
			r.Counts.NewFindings++
		}
	}
	return r
}

// writeResult replaces path with r through a temporary file, so a reader never
// sees a partial result.
func writeResult(path string, r gateresult.Result) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gatelo-result-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close() // closed already when the rename failed
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := gateresult.Encode(tmp, r); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
