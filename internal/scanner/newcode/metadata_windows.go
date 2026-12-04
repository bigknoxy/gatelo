//go:build windows

package newcode

import (
	"fmt"
	"os"
)

func openMetadataRoot(dir string) (*os.Root, error) {
	return os.OpenRoot(dir)
}

func openMetadata(root *os.Root, name string) (*os.File, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, fmt.Errorf("%q is not a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	return sameFile(f, info)
}

func openMetadataPath(path string, noFollow bool) (*os.File, error) {
	stat := os.Stat
	if noFollow {
		stat = os.Lstat
	}
	info, err := stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return sameFile(f, info)
}

func sameFile(f *os.File, info os.FileInfo) (*os.File, error) {
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, fmt.Errorf("%q changed while it was opened", f.Name())
	}
	return f, nil
}

func scratchOwned(info os.FileInfo) bool {
	return true
}

// Windows keeps its existing path handling. These checks do not validate
// ownership or ACLs of the scratch and Git paths or their ancestors.
func checkScratchParent(string) error { return nil }

func checkGitExecutable(string) error { return nil }
