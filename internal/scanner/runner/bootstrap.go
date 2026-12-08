package runner

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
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

// verifyBootstrap is the check of the file on disk against the embedded bytes.
// A variable only so that a test can prove the check is what refuses.
var verifyBootstrap = func(got []byte) bool { return bytes.Equal(got, nodeBootstrap) }

// bootstrapPath is where the bootstrap for an engine install lives: a file
// named after its own digest in the directory that holds the install, not in
// the install, whose file set is verified as it was extracted.
func bootstrapPath(installDir string) string {
	sum := sha256.Sum256(nodeBootstrap)
	return filepath.Join(filepath.Dir(installDir), ".gatelo-node-bootstrap-"+hex.EncodeToString(sum[:8])+".js")
}

// ensureBootstrap makes sure the bootstrap exists next to installDir with
// exactly the embedded content and returns its path. A missing file is written
// (temporary file, then rename). An existing file is never overwritten: one
// with other content, or that is not a regular file, fails the launch.
func ensureBootstrap(installDir string) (string, error) {
	path := bootstrapPath(installDir)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		tmp, err := os.CreateTemp(filepath.Dir(path), ".gatelo-bootstrap-*")
		if err != nil {
			return "", fmt.Errorf("node bootstrap: %w", err)
		}
		defer os.Remove(tmp.Name())
		_, werr := tmp.Write(nodeBootstrap)
		cerr := tmp.Close()
		if err := errors.Join(werr, cerr, os.Chmod(tmp.Name(), 0o444)); err != nil {
			return "", fmt.Errorf("node bootstrap: %w", err)
		}
		if err := os.Rename(tmp.Name(), path); err != nil {
			return "", fmt.Errorf("node bootstrap: %w", err)
		}
	} else if err != nil {
		return "", fmt.Errorf("node bootstrap: %w", err)
	}
	// Check what is there now, whoever wrote it.
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("node bootstrap: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("node bootstrap is not a regular file")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("node bootstrap: %w", err)
	}
	if !verifyBootstrap(got) {
		return "", errors.New("node bootstrap on disk differs from the embedded one")
	}
	return path, nil
}
