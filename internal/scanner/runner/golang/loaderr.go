package golang

import "strings"

// CompileRule is the staticcheck rule id for a package that failed to load or
// compile. staticcheck exits 0 for it under -f sarif.
const CompileRule = "compile"

// offlineHint replaces a load error caused by dependencies the offline,
// hermetic run cannot fetch.
const offlineHint = "dependencies not available offline: run `go mod vendor`, or `go mod download` with GATELO_GOMODCACHE=<dir>"

// offlineMarkers are the go tool messages for a missing dependency.
var offlineMarkers = []string{
	"missing go.sum entry",
	"cannot find module providing",
	"module lookup disabled by GOPROXY=off",
	"no required module provides package",
}

// ClassifyLoadError returns the offline-dependency hint when msg is a load
// error caused by a dependency that is not available, and "" otherwise.
func ClassifyLoadError(msg string) string {
	for _, m := range offlineMarkers {
		if strings.Contains(msg, m) {
			return offlineHint
		}
	}
	return ""
}

// StderrLoadError reports whether a gosec stderr line says a package failed to
// load or type-check. gosec exits 0 for it and leaves no trace in its SARIF,
// so the package would be silently unanalysed. The wording is gosec's own and
// may change: re-run the spike on a gosec bump.
func StderrLoadError(line string) bool {
	line = strings.TrimRight(line, "\r\n ")
	return strings.Contains(line, "Error building the SSA representation") ||
		strings.Contains(line, "has type errors")
}
