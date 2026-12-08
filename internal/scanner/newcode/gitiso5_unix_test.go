//go:build unix

package newcode

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestGitIsolationTrustedAncestors(t *testing.T) {
	ancestor, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(ancestor, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	git := filepath.Join(child, "git")
	if err := writeExecutable(git, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	checkout := t.TempDir()

	if err := os.Chmod(ancestor, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkScratchParent(child); err == nil || !strings.Contains(err.Error(), ancestor+"\"") {
		t.Fatalf("expected scratch ancestor %q to be rejected, got %v", ancestor, err)
	}
	if _, err := resolveGit(git, checkout); err == nil || !strings.Contains(err.Error(), ancestor+"\"") {
		t.Fatalf("expected Git ancestor %q to be rejected, got %v", ancestor, err)
	}

	if err := os.Chmod(ancestor, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := checkScratchParent(child); err != nil {
		t.Fatalf("expected the sticky scratch ancestor to protect its child: %v", err)
	}
	if got, err := resolveGit(git, checkout); err != nil || got != git {
		t.Fatalf("expected the sticky Git ancestor to protect its child, got %q, %v", got, err)
	}
}

func TestGitIsolationStickyChildOwner(t *testing.T) {
	dir := t.TempDir()
	child := filepath.Join(dir, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	parentInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	childInfo, err := os.Stat(child)
	if err != nil {
		t.Fatal(err)
	}
	if !trustedAncestor(parentInfo, childInfo) {
		t.Fatal("expected sticky ancestor to protect its child owned by the effective user")
	}

	// Substitute only the uid so the test needs no chown privilege.
	foreign := *childInfo.Sys().(*syscall.Stat_t)
	foreign.Uid = foreignUID(foreign.Uid)
	if trustedAncestor(parentInfo, statWithUID{childInfo, foreign}) {
		t.Fatal("accepted a foreign-owned child in a writable sticky ancestor")
	}

	foreign = *parentInfo.Sys().(*syscall.Stat_t)
	foreign.Uid = foreignUID(foreign.Uid)
	if trustedAncestor(statWithUID{parentInfo, foreign}, childInfo) {
		t.Fatal("accepted a foreign-owned sticky ancestor")
	}
}

func foreignUID(uid uint32) uint32 {
	if uid == 1 {
		return 2
	}
	return 1
}
