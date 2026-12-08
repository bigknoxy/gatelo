//go:build !windows

package runner

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// swapTree has directory a holding f, and directory b holding f and only.
// swap moves a aside and puts a symlink to b, inside the root, in its place.
func swapTree(t *testing.T) (root string, swap func()) {
	t.Helper()
	root = t.TempDir()
	for _, p := range []string{"a/f", "a/sub/deep", "b/f", "b/only", "b/sub/other"} {
		r2Write(t, filepath.Join(root, filepath.FromSlash(p)))
	}
	return root, func() {
		if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "a.orig")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
			t.Fatal(err)
		}
	}
}

func checker(t *testing.T, root string) *pathChecker {
	t.Helper()
	c, err := newPathChecker(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	return c
}

func TestR2FixSwapBetweenValidations(t *testing.T) {
	root, swap := swapTree(t)
	c := checker(t, root)
	if err := c.check("a/f"); err != nil {
		t.Fatal(err)
	}
	swap()
	// These exist only below the symlink target.
	for _, p := range []string{"a/only", "a/sub/other"} {
		if err := c.check(p); err == nil {
			t.Fatalf("%s was read through the symlink", p)
		}
	}
	// These exist only in the original directory.
	if err := c.check("a/sub/deep"); err != nil {
		t.Fatalf("original directory: %v", err)
	}
}

func TestR2FixSwapBetweenLstatAndOpen(t *testing.T) {
	root, swap := swapTree(t)
	c := checker(t, root)
	c.beforeOpen = func(string) { swap() }
	err := c.check("a/f")
	if err == nil || !strings.Contains(err.Error(), "changed while being checked") {
		t.Fatalf("err %v", err)
	}
	if _, ok := c.dirs["a"]; ok {
		t.Fatal("the swapped directory was cached")
	}
}

func TestR2FixFIFOSwapDoesNotBlock(t *testing.T) {
	root, _ := swapTree(t)
	c := checker(t, root)
	c.beforeOpen = func(string) {
		if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "a.orig")); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(filepath.Join(root, "a"), 0o600); err != nil {
			t.Error(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- c.check("a/f") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted")
		}
	case <-time.After(10 * time.Second):
		// Release the blocked open before failing.
		if w, err := os.OpenFile(filepath.Join(root, "a"), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("blocked on a FIFO")
	}
}
