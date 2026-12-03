// Package sarif imports SARIF 2.1.0 logs from any tool into model.Finding
// values and writes findings back out as a minimal SARIF 2.1.0 log.
//
// Parse is defensive: every file path is made repo-relative and a path that
// would escape the repo root is dropped, never returned.
package sarif
