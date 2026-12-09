package runner

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// nodeBootstrap confines Node's module resolution to the engine install; see
// the file. It is part of the binary, never read from the engine install.
//
//go:embed node_bootstrap.js
var nodeBootstrap []byte

// nodeBootstrapName is the file name of the bootstrap in the per-run directory.
const nodeBootstrapName = ".gatelo-bootstrap.js"

// writeBootstrap writes the embedded bootstrap into dir, the per-run directory
// of one Node launch, and returns its path. The file is new (never an existing
// one, so nothing is replaced) and read-only; the directory is removed after
// the run.
func writeBootstrap(dir string) (string, error) {
	path := filepath.Join(dir, nodeBootstrapName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return "", fmt.Errorf("node bootstrap: %w", err)
	}
	_, werr := f.Write(nodeBootstrap)
	if err := errors.Join(werr, f.Close()); err != nil {
		return "", fmt.Errorf("node bootstrap: %w", err)
	}
	return path, nil
}
