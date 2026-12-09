package scancmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"gatelo"
	"gatelo/internal/scanner/engines"
	"gatelo/internal/scanner/execcmd"
	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/roslyn"
)

// bundleName is the file gatelo exec writes last; its presence marks evidence.
const bundleName = "bundle.json"

// execEvidenceDir returns the evidence directory to import: the explicit one,
// else <root>/.gatelo/exec when a bundle is there. An empty result means none.
func execEvidenceDir(root, explicit string, stderr io.Writer) string {
	if explicit != "" {
		return resolve(root, explicit)
	}
	dir := filepath.Join(root, ".gatelo", "exec")
	if _, err := os.Stat(filepath.Join(dir, bundleName)); err != nil {
		return ""
	}
	fmt.Fprintf(stderr, "gatelo scan: using gatelo exec evidence from %s\n", dir)
	return dir
}

// ingestExec imports verified gatelo exec evidence as engine roslyn. It fails
// closed: anything but a complete, valid import returns ok=false.
func ingestExec(root, dir string, stderr io.Writer) (runner.Result, bool) {
	version := "unknown"
	if lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{}); err == nil {
		if e := lock.Engine(execcmd.LockName); e != nil {
			version = e.Version
		}
	}
	start := time.Now()
	r := runner.Ingest(&roslyn.Adapter{}, root, dir, filepath.Join(dir, "merged.sarif"), runner.Options{Version: version})
	if r.Duration == 0 {
		r.Duration = time.Since(start)
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(stderr, "gatelo scan: engine %s warning: %s\n", r.Engine, w)
	}
	fmt.Fprintf(stderr, "gatelo scan: engine %s version=%s status=%s findings=%d\n", r.Engine, r.Version, r.Status, len(r.Findings))
	if r.Status != runner.StatusOK {
		fmt.Fprintf(stderr, "gatelo scan: engine %s %s: %s\n", r.Engine, r.Status, r.Reason)
	} else if r.Partial {
		// Files outside every built project were not analysed; the gate would
		// otherwise pass them silently.
		fmt.Fprintf(stderr, "gatelo scan: engine %s analysis partial: %d C# file(s) not in a built project\n", r.Engine, len(r.Coverage.Skipped))
	}
	if r.Status != runner.StatusOK || r.Partial {
		fmt.Fprintln(stderr, "gatelo scan: analysis incomplete; the quality gate was not evaluated")
		return r, false
	}
	return r, true
}
