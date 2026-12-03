//go:build !windows

package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The directory is moved and a symlink to its new place is left under the old
// name, between the Lstat and the open. The opened directory is then the very
// one that was seen first, so comparing the two is not enough.
func TestSwapForSymlinkToSameDirectory(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "a", "f"))
	c := checker(t, root)
	c.beforeOpen = func(string) {
		if err := os.Rename(filepath.Join(root, "a"), filepath.Join(root, "b")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
			t.Fatal(err)
		}
	}
	err := c.check("a/f")
	if err == nil || !strings.Contains(err.Error(), "changed while being checked") {
		t.Fatalf("err %v", err)
	}
	if _, ok := c.dirs["a"]; ok {
		t.Fatal("the swapped directory was cached")
	}
}
