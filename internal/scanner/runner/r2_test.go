package runner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/sarif"
)

// r2Result is one SARIF result whose primary location is primary and whose
// relatedLocations are related.
func r2Result(primary string, related ...string) string {
	p, _ := json.Marshal(primary)
	s := `{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":` + string(p) + `},"region":{"startLine":1}}}]`
	if len(related) > 0 {
		var locs []string
		for _, r := range related {
			q, _ := json.Marshal(r)
			locs = append(locs, `{"physicalLocation":{"artifactLocation":{"uri":`+string(q)+`}}}`)
		}
		s += `,"relatedLocations":[` + strings.Join(locs, ",") + `]`
	}
	return s + "}"
}

// r2Doc is a SARIF log with one run. invocations may be empty.
func r2Doc(invocations string, results ...string) string {
	run := `{"tool":{"driver":{"name":"x"}}`
	if invocations != "" {
		run += `,"invocations":[` + invocations + `]`
	}
	return `{"version":"2.1.0","runs":[` + run + `,"results":[` + strings.Join(results, ",") + `]}]}`
}

// r2Run writes doc to a file and runs a fake engine that copies it to the
// SARIF output path. The document never goes through a shell quote.
func r2Run(t *testing.T, a Adapter, root, doc string, opts Options) Result {
	t.Helper()
	docPath := filepath.Join(t.TempDir(), "doc.sarif")
	if err := os.WriteFile(docPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := script(t, "cat '"+docPath+"' > \"$1\"")
	return Run(context.Background(), a, exe, root, opts)
}

func r2Write(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A path through a symlinked directory is refused for an engine that did not
// set RawPaths. This was the gap R2 closes.
func TestR2NonRawEngineIsValidated(t *testing.T) {
	root := t.TempDir()
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("missing.txt")), Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "missing.txt") {
		t.Fatalf("%+v", r)
	}
}

func TestR2SymlinkedParent(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "real", "f.txt"))
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("linked/f.txt")), Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "not a directory") {
		t.Fatalf("%+v", r)
	}
}

func TestR2SymlinkedLeaf(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "real.txt"))
	if err := os.Symlink(filepath.Join(root, "real.txt"), filepath.Join(root, "leaf.txt")); err != nil {
		t.Fatal(err)
	}
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("leaf.txt")), Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "not a regular file") {
		t.Fatalf("%+v", r)
	}
}

func TestR2DirectoryAsFinding(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("d")), Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "not a regular file") {
		t.Fatalf("%+v", r)
	}
}

// The name must match the directory entry exactly. This runs only where the
// temporary directory is case-insensitive; elsewhere it is skipped.
func TestR2WrongCaseIsRejected(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "caseprobe"))
	if _, err := os.Lstat(filepath.Join(root, "CASEPROBE")); err != nil {
		t.Skip("temporary directory is case-sensitive; wrong-case check not exercised")
	}
	r2Write(t, filepath.Join(root, "Report.txt"))
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("report.txt")), Options{})
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, "not stored under that name") {
		t.Fatalf("%+v", r)
	}
	// The exact name still passes on the same tree.
	r = r2Run(t, fake{}, root, r2Doc("", r2Result("Report.txt")), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("exact name: %+v", r)
	}
}

// A bad secondary location is dropped, counted in a warning, and the finding
// it belongs to is kept.
func TestRunDropsBadSecondaryLocation(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	r2Write(t, filepath.Join(root, "g.txt"))
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("f.txt", "missing", "g.txt")), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
	secs := r.Findings[0].SecondaryLocations
	if len(secs) != 1 || secs[0].Location.Path != "g.txt" {
		t.Fatalf("secondaries %+v", secs)
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "dropped 1 secondary location") {
		t.Fatalf("warnings %q", r.Warnings)
	}
}

// Notification paths are validated. A missing one fails the run (decision:
// fail closed; the spec does not say otherwise).
func TestR2NotificationPaths(t *testing.T) {
	note := func(uri string) string {
		u, _ := json.Marshal(uri)
		return `{"level":"warning","message":{"text":"n"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":` + string(u) + `}}}]}`
	}
	inv := func(n string) string {
		return `{"executionSuccessful":true,"toolExecutionNotifications":[` + n + `]}`
	}
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	r2Write(t, filepath.Join(root, "ok.txt"))

	r := r2Run(t, fake{}, root, r2Doc(inv(note("ok.txt")), r2Result("f.txt")), Options{})
	if r.Status != StatusOK {
		t.Fatalf("valid notification: %+v", r)
	}
	// The runner does not yet ask the parser for invocations, so the check is
	// exercised directly.
	paths := func(p string) []sarif.Notification { return []sarif.Notification{{Paths: []string{p}}} }
	if _, err := validateFindingPaths(root, nil, paths("ok.txt"), 0); err != nil {
		t.Fatalf("valid notification path: %v", err)
	}
	if _, err := validateFindingPaths(root, nil, paths("gone.txt"), 0); err == nil || !strings.Contains(err.Error(), "gone.txt") {
		t.Fatalf("bad notification path: %v", err)
	}
}

func TestR2MissingSecondaryDoesNotFailRawEngine(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	r := r2Run(t, rawFake{}, root, r2Doc("", r2Result("f.txt", "nope")), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 || len(r.Findings[0].SecondaryLocations) != 0 {
		t.Fatalf("%+v", r)
	}
}

// The runner must never return a finding list that has lost a finding: a
// bad primary path fails the whole run instead.
func TestR2BadPrimaryFailsWholeRun(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("f.txt"), r2Result("missing.txt")), Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("%+v", r)
	}
}
