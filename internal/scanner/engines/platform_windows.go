//go:build windows

package engines

import (
	"fmt"
	"os"
	"syscall"
	unsf "unsafe"
)

// Windows cache checks. Only what is portable without x/sys is done: the
// cache directories must not be symlinks/junctions (reparse points) and must
// be directories. Ownership and ACLs are NOT inspected: Go's standard library
// offers no way to read a DACL, so a cache root that other principals can
// write to is not detected. Place the cache under a per-user directory
// (e.g. %LOCALAPPDATA%) whose inherited ACL is user-only.
func checkCacheDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return unsafeCache("%s is a symlink or reparse point", path)
	}
	if !fi.IsDir() {
		return unsafeCache("%s is not a directory", path)
	}
	return nil
}

// openNoFollow opens a file read-only. A reparse point at the final
// component is detected by comparing Lstat before open with Stat of the
// opened handle (os.SameFile), which narrows but does not eliminate the
// race that O_NOFOLLOW removes on unix.
func openNoFollow(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, fmt.Errorf("%w: %s is a symlink or reparse point", ErrUnsafeCache, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, fmt.Errorf("%w: %s changed while opening", ErrUnsafeCache, path)
	}
	return f, nil
}

func openLockFile(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, fmt.Errorf("%w: %s is a symlink or reparse point", ErrUnsafeCache, path)
	}
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
}

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x1
	lockfileExclusiveLock   = 0x2
	errLockViolation        = syscall.Errno(33)  // ERROR_LOCK_VIOLATION
	errIOPending            = syscall.Errno(997) // ERROR_IO_PENDING
)

// tryLock takes a non-blocking exclusive LockFileEx lock on byte 0. Windows
// releases it when the handle closes, including on process death.
func tryLock(f *os.File) (bool, error) {
	var ol syscall.Overlapped
	r, _, e := procLockFileEx.Call(f.Fd(), lockfileExclusiveLock|lockfileFailImmediately, 0, 1, 0, uintptr(unsf.Pointer(&ol)))
	if r != 0 {
		return true, nil
	}
	if e == errLockViolation || e == errIOPending {
		return false, nil
	}
	return false, e
}

func unlock(f *os.File) {
	var ol syscall.Overlapped
	procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsf.Pointer(&ol)))
}

// syncDir is a no-op on Windows: directories cannot be opened for flushing
// through the standard library (NTFS journals metadata itself). File data is
// still fsynced.
func syncDir(path string) error { return nil }
