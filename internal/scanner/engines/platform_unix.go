//go:build unix

package engines

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkCacheDir refuses a cache directory that is a symlink, is not a
// directory, is not owned by the effective uid, or is group/world-writable.
func checkCacheDir(path string) error {
	return checkCacheDirAs(path, uint32(os.Geteuid())) // #nosec G115 -- euid is non-negative and fits uint32 on unix
}

func checkCacheDirAs(path string, euid uint32) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return unsafeCache("%s is a symlink", path)
	}
	if !fi.IsDir() {
		return unsafeCache("%s is not a directory", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return unsafeCache("%s: cannot determine owner", path)
	}
	if st.Uid != euid {
		return unsafeCache("%s is owned by uid %d, not %d", path, st.Uid, euid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return unsafeCache("%s is group- or world-writable (%v)", path, fi.Mode().Perm())
	}
	return nil
}

// openNoFollow opens a file read-only without following a final symlink and
// without blocking on a FIFO. The caller must fstat the result.
func openNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeCache, path)
		}
		return nil, err
	}
	return f, nil
}

// openLockFile opens (creating if needed) a lock file without following a
// final symlink.
func openLockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeCache, path)
		}
		return nil, err
	}
	return f, nil
}

// tryLock takes a non-blocking exclusive advisory lock. The kernel drops it
// when the process dies, so there is no stale-lock takeover.
func tryLock(f *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return false, nil
		default:
			return false, err
		}
	}
}

func unlock(f *os.File) { syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

// syncDir fsyncs a directory so renames and creations inside it are durable.
func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
