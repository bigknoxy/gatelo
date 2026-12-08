//go:build unix

package newcode

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func openMetadataRoot(dir string) (*os.Root, error) {
	// A trailing slash requires a directory at the kernel open, even if
	// the path was replaced after discovery.
	return os.OpenRoot(dir + "/")
}

func openMetadata(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func openMetadataPath(path string, noFollow bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if noFollow {
		flags |= syscall.O_NOFOLLOW
	}
	return os.OpenFile(path, flags, 0)
}

func scratchOwned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) // #nosec G115 -- euid is non-negative and fits uint32 on unix
}

func trustedOwner(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || st.Uid == uint32(os.Geteuid())) // #nosec G115 -- euid is non-negative and fits uint32 on unix
}

func trustedAncestor(dir, child os.FileInfo) bool {
	mode := dir.Mode()
	return dir.IsDir() && trustedOwner(dir) &&
		(mode&0o022 == 0 || mode&os.ModeSticky != 0 && (child == nil || trustedOwner(child)))
}

// checkAncestors walks a resolved absolute path. Lstat rejects symlinks that
// appear in place of any of its directories.
func checkAncestors(path string, child os.FileInfo) error {
	for {
		dir, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("directory %q: %w", path, err)
		}
		if !trustedAncestor(dir, child) {
			return fmt.Errorf("directory %q has an untrusted owner or type, or is writable by group or other users without sticky-bit protection for the child entry", path)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path, child = parent, dir
	}
}

func checkScratchParent(path string) error {
	if err := checkAncestors(path, nil); err != nil {
		return fmt.Errorf("temporary directory %q: %w; set TMPDIR to a private directory", path, err)
	}
	return nil
}

func checkGitExecutable(path string) error {
	file, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("git executable %q: %w", path, err)
	}
	if err := checkGitFile(path, file); err != nil {
		return err
	}
	return checkAncestors(filepath.Dir(path), file)
}

// checkGitFile checks the git executable itself: a regular file, owned by
// root or the effective user, and not writable by group or other users.
func checkGitFile(path string, file os.FileInfo) error {
	if !file.Mode().IsRegular() || !trustedOwner(file) {
		return fmt.Errorf("git executable %q is not a regular file owned by root or the effective user", path)
	}
	if file.Mode()&0o022 != 0 {
		return fmt.Errorf("git executable %q is writable by group or other users", path)
	}
	return nil
}
