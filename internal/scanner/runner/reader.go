package runner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ErrTooLarge reports a file with more bytes than the caller allowed.
var ErrTooLarge = errors.New("file is larger than the allowed size")

// FileReader reads regular files of one tree through the same handle walk the
// runner uses to check finding paths: every directory on the way is verified
// and held open, no component may be a symlink, every component must be stored
// under exactly the given name, and the file must be regular both before and
// after it is opened and be the same file each time.
type FileReader struct{ c *pathChecker }

// NewFileReader opens root for reading.
func NewFileReader(root string) (*FileReader, error) {
	c, err := newPathChecker(root)
	if err != nil {
		return nil, err
	}
	return &FileReader{c: c}, nil
}

// Close releases the directory handles.
func (r *FileReader) Close() { r.c.close() }

// Read returns the content of the regular file at the relative slash path rel
// and its Lstat result as seen before the open. A file with more than max bytes
// fails with ErrTooLarge. The open never blocks on a FIFO swapped in for the
// file.
func (r *FileReader) Read(rel string, max int64) ([]byte, os.FileInfo, error) {
	dir, name, before, err := r.c.locate(filepath.FromSlash(rel))
	if err != nil {
		return nil, nil, err
	}
	shown := sanitize(rel)
	f, err := dir.handle.OpenFile(name, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("file %q: %w", shown, cleanError{err})
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("file %q: %w", shown, cleanError{err})
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, nil, fmt.Errorf("file %q: %w", shown, errChanged)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, nil, fmt.Errorf("file %q: %w", shown, cleanError{err})
	}
	if int64(len(data)) > max {
		return nil, nil, fmt.Errorf("file %q: %w", shown, ErrTooLarge)
	}
	after, err := dir.handle.Lstat(name)
	if err != nil {
		return nil, nil, fmt.Errorf("file %q: %w", shown, cleanError{err})
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, nil, fmt.Errorf("file %q: %w", shown, errChanged)
	}
	return data, before, nil
}

// openStdinFile opens the file name, a plain file name, in the run's private
// directory dir.
func openStdinFile(dir, name string) (*os.File, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return nil, errors.New("the adapter's input file is not a plain file name")
	}
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("the adapter's input file is not a regular file")
	}
	return f, nil
}
