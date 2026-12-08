//go:build !windows

package runner

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO is not a regular file. Lstat must reject it without opening it, so
// validation cannot block.
func TestR2FIFOIsRejectedWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := r2Run(t, fake{}, root, r2Doc("", r2Result("pipe")), Options{Timeout: 20 * time.Second})
	if r.Status != StatusFailed || r.Findings != nil || r.Duration > 10*time.Second {
		t.Fatalf("%+v", r)
	}
}

// On POSIX a backslash is an ordinary name character. A finding named a\b.py
// must stay on that file and must not move to a/b.py.
func TestR2BackslashIsLiteralOnPOSIX(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, `a\b.py`))
	r := r2Run(t, fake{}, root, r2Doc("", r2Result(`a\b.py`)), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 || r.Findings[0].Location.Path != `a\b.py` {
		t.Fatalf("%+v", r)
	}

	// Only a/b.py exists: the backslash name must not be attributed to it.
	root = t.TempDir()
	r2Write(t, filepath.Join(root, "a", "b.py"))
	r = r2Run(t, fake{}, root, r2Doc("", r2Result(`a\b.py`)), Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("attributed to a/b.py: %+v", r)
	}
}
