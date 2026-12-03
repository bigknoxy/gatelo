//go:build !linux

package runner

import (
	"os"
	"runtime"
)

// openSubdir opens the directory entry name of parent. The standard library
// offers no open here that refuses a symlink and yields a Root, so a symlink
// that stays inside the parent is followed; openDir detects that afterwards.
func openSubdir(parent *os.Root, name string) (*os.Root, error) {
	if runtime.GOOS != "windows" {
		// With a trailing separator the open fails on a FIFO swapped in after
		// the Lstat; without it the open would block.
		name += "/"
	}
	return parent.OpenRoot(name)
}
