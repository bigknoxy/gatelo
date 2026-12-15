//go:build unix

package golang

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPrepareVendorFIFOModulesTxt(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": modFile, "a.go": "package m\n", "vendor/x/x.go": "package x\n"})
	if err := syscall.Mkfifo(filepath.Join(root, "vendor", "modules.txt"), 0o600); err != nil {
		t.Skip("mkfifo: ", err)
	}
	t.Setenv("GATELO_GOMODCACHE", "")
	done := make(chan error, 1)
	go func() { done <- Prepare(root, t.TempDir(), nil) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "vendor/modules.txt is not a regular file") {
			t.Fatalf("err=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Prepare blocked reading a FIFO")
	}
}
