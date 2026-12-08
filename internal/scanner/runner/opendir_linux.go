//go:build linux

package runner

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// openSubdir opens the directory entry name of parent without following a
// symlink: openat with O_NOFOLLOW and O_DIRECTORY relative to the parent's
// descriptor. os.Root has no such open, and cannot be built from a descriptor,
// so the new Root is opened through the descriptor's /proc entry. Without
// /proc the open fails. name must be a single path component.
func openSubdir(parent *os.Root, name string) (*os.Root, error) {
	dir, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	var fd int
	for {
		fd, err = syscall.Openat(int(dir.Fd()), name, flags, 0)
		if err != syscall.EINTR {
			break
		}
	}
	if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
		// The caller saw a directory under this name.
		return nil, errChanged
	}
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	defer syscall.Close(fd)
	sub, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return nil, fmt.Errorf("open directory through /proc: %w", err)
	}
	return sub, nil
}
