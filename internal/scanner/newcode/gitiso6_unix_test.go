//go:build unix

package newcode

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Check that a git file owned by a different unprivileged user is rejected
// even when its mode is private.
func TestGitIsolationGitFileOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "git")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkGitFile(path, info); err != nil {
		t.Fatalf("own git file rejected: %v", err)
	}
	stat := *info.Sys().(*syscall.Stat_t)
	stat.Uid = foreignUID(stat.Uid)
	if err := checkGitFile(path, statWithUID{info, stat}); err == nil {
		t.Fatal("expected rejection of a git file owned by a different unprivileged user")
	}
}
