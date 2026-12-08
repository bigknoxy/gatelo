package newcode

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Repository discovery. It replaces `git rev-parse --show-toplevel` and
// --show-prefix, which would read the checkout's configuration. GIT_DIR,
// GIT_WORK_TREE, core.worktree and safe.directory have no effect.

const (
	maxPointerFile = 64 << 10 // .git and commondir files
	maxShallow     = 16 << 20
	maxIndex       = 128 << 20
)

type repository struct {
	root      string // top level of the working tree, symlinks resolved
	prefix    string // Dir below root, slash separated, with a trailing slash; "" at the root
	gitDir    string // HEAD, index, per-worktree refs
	commonDir string // refs, packed-refs, shallow, objects
	objects   string
}

// discover walks up from dir to the first directory that holds a .git entry,
// which must be a git directory or a "gitdir:" file.
func discover(dir string) (repository, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return repository{}, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return repository{}, err
	}
	if st, err := os.Stat(real); err != nil {
		return repository{}, err
	} else if !st.IsDir() {
		return repository{}, fmt.Errorf("%q is not a directory", dir)
	}
	var below []string // components from the candidate root down to real
	for root := real; ; {
		dotGit := filepath.Join(root, ".git")
		info, err := os.Lstat(dotGit)
		if err == nil {
			r, err := openRepository(root, dotGit, info)
			if err != nil {
				return repository{}, err
			}
			r.prefix, err = prefixOf(root, below)
			return r, err
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return repository{}, err
		}
		parent := filepath.Dir(root)
		if parent == root {
			return repository{}, fmt.Errorf("%q is not a git repository (or any of the parent directories): no .git found", dir)
		}
		below = append([]string{filepath.Base(root)}, below...)
		root = parent
	}
}

// prefixOf joins the components below root as git prints a prefix. On a
// case-insensitive file system a component is written as the directory lists
// it, not as the caller typed it.
func prefixOf(root string, below []string) (string, error) {
	prefix, dir := "", root
	for _, name := range below {
		listed, err := listedName(dir, name, true, maxDirectoryEntries)
		if err != nil {
			return "", err
		}
		if listed == "" || strings.EqualFold(listed, ".git") || checkPath(listed) != nil {
			return "", fmt.Errorf("directory %q is not part of a working tree", filepath.Join(dir, name))
		}
		prefix += listed + "/"
		dir = filepath.Join(dir, listed)
	}
	return prefix, nil
}

const maxDirectoryEntries = 1_000_000

// listedName gives precedence to exact spelling. For worktree prefixes it
// can also recover the spelling of a filesystem alias by comparing identity.
func listedName(dir, name string, allowAlias bool, limit int) (string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer f.Close()

	var want fs.FileInfo
	if allowAlias {
		want, err = os.Stat(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
	}
	fallback := ""
	for {
		entries, err := f.ReadDir(min(1024, limit+1))
		for _, entry := range entries {
			if limit == 0 {
				return "", fmt.Errorf("directory %q exceeds the directory entry limit", dir)
			}
			limit--
			if entry.Name() == name {
				return name, nil
			}
			if allowAlias && fallback == "" {
				if got, err := entry.Info(); err == nil && os.SameFile(want, got) {
					fallback = entry.Name()
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return fallback, nil
		}
		if err != nil {
			return "", err
		}
	}
}

func openRepository(root, dotGit string, info fs.FileInfo) (repository, error) {
	r := repository{root: root}
	switch {
	case info.IsDir():
		r.gitDir, r.commonDir = dotGit, dotGit
	case info.Mode().IsRegular():
		target, err := readPointer(root, ".git", "gitdir: ")
		if err != nil {
			return r, err
		}
		if r.gitDir, err = resolveDir(root, target); err != nil {
			return r, fmt.Errorf("git directory named by %q: %w", dotGit, err)
		}
		r.commonDir = r.gitDir
		_, err = os.Lstat(filepath.Join(r.gitDir, "commondir"))
		switch {
		case err == nil:
			common, err := readPointer(r.gitDir, "commondir", "")
			if err != nil {
				return r, err
			}
			if r.commonDir, err = resolveDir(r.gitDir, common); err != nil {
				return r, fmt.Errorf("common git directory of %q: %w", r.gitDir, err)
			}
		case !errors.Is(err, fs.ErrNotExist):
			return r, err
		}
	default:
		return r, fmt.Errorf("%q is neither a directory nor a regular file (a symlink is not followed)", dotGit)
	}
	r.objects = filepath.Join(r.commonDir, "objects")
	if st, err := os.Stat(r.objects); err != nil {
		return r, fmt.Errorf("not a git repository: object directory: %w", err)
	} else if !st.IsDir() {
		return r, fmt.Errorf("not a git repository: %q is not a directory", r.objects)
	}
	return r, nil
}

// readPointer reads a file holding prefix and a path on a single line.
func readPointer(dir, name, prefix string) (string, error) {
	var data []byte
	var found bool
	var err error
	if name == ".git" {
		path := filepath.Join(dir, name)
		data, err = readMetadataPath(path, maxPointerFile, true)
		found = err == nil
	} else {
		data, found, err = readRegular(dir, name, maxPointerFile)
	}
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("%q is not a readable file", filepath.Join(dir, name))
	}
	line := string(data)
	if s, ok := strings.CutSuffix(line, "\n"); ok {
		line = strings.TrimSuffix(s, "\r")
	}
	path, ok := strings.CutPrefix(line, prefix)
	if !ok || path == "" || strings.ContainsAny(path, "\x00\r\n") {
		return "", fmt.Errorf("malformed file %q", filepath.Join(dir, name))
	}
	return path, nil
}

// resolveDir resolves path, relative to base, to an existing directory. The
// two are not joined lexically: ".." after a symlink means what it means to
// the file system.
func resolveDir(base, path string) (string, error) {
	path = filepath.FromSlash(path)
	if !filepath.IsAbs(path) {
		path = base + string(filepath.Separator) + path
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%q is not a directory", real)
	}
	return real, nil
}

// readRegular reads the regular file name (slash separated) of at most max
// bytes below dir. A symlink cannot lead out of dir. found is false if there is
// no such file: nothing at the name, or a directory.
func readRegular(dir, name string, max int64) (data []byte, found bool, err error) {
	root, err := openMetadataRoot(dir)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	local, err := filepath.Localize(name)
	if err != nil {
		return nil, false, fmt.Errorf("unusable file name %q: %w", name, err)
	}
	f, err := openMetadata(root, local)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if st.IsDir() {
		return nil, false, nil
	}
	data, err = readMetadata(f, st, max)
	return data, err == nil, err
}

func readMetadata(f *os.File, st fs.FileInfo, max int64) ([]byte, error) {
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", f.Name())
	}
	size := st.Size()
	if size < 0 || size > max {
		return nil, fmt.Errorf("%q is larger than %d bytes", f.Name(), max)
	}
	data := make([]byte, int(size))
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if after.Size() != size {
		return nil, fmt.Errorf("%q changed size while it was read", f.Name())
	}
	return data, nil
}

// readShallow returns the content of the shallow file, or nil if the
// repository is not shallow. Every line must be a full object ID.
func readShallow(commonDir string, hexLen int) ([]byte, error) {
	data, found, err := readRegular(commonDir, "shallow", maxShallow)
	if err != nil {
		return nil, fmt.Errorf("shallow file: %w", err)
	}
	if !found {
		if _, err := os.Lstat(filepath.Join(commonDir, "shallow")); !errors.Is(err, fs.ErrNotExist) {
			return nil, errors.New("shallow file: not a regular file")
		}
		return nil, nil
	}
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, errors.New("malformed shallow file: missing final newline")
	}
	for i, line := range bytes.Split(data[:len(data)-1], []byte("\n")) {
		if !isHex(string(line), hexLen) {
			return nil, fmt.Errorf("malformed shallow file: line %d is not an object ID", i+1)
		}
	}
	return data, nil
}

func checkIndex(path string, hexLen int) error {
	_, err := loadIndex(path, hexLen)
	return err
}

func readMetadataPath(path string, max int64, noFollow bool) ([]byte, error) {
	f, err := openMetadataPath(path, noFollow)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return readMetadata(f, st, max)
}

// loadIndex rejects an index that is not self-contained: a split index keeps
// entries in a sharedindex file of the checkout and a sparse index stands in
// directories for files. Neither is supported. A missing index is empty.
func loadIndex(path string, hexLen int) ([]byte, error) {
	data, err := readMetadataPath(path, maxIndex, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("unreadable index %q: %w", path, err)
	}
	signature, err := indexExtensions(bufio.NewReader(bytes.NewReader(data)), int64(len(data)), int64(hexLen/2))
	if err != nil {
		return nil, fmt.Errorf("unreadable index %q: %w", path, err)
	}
	switch signature {
	case "link":
		return nil, errors.New("the repository uses a split index, which is not supported; run `git update-index --no-split-index` and retry")
	case "sdir":
		return nil, errors.New("the repository uses a sparse index, which is not supported; run `git sparse-checkout reapply --no-sparse-index` and retry")
	}
	return data, nil
}

// indexExtensions reads an index of size bytes and returns the first "link" or
// "sdir" extension signature, or "". See gitformat-index(5).
func indexExtensions(r *bufio.Reader, size, hashLen int64) (string, error) {
	var pos int64
	read := func(n int64) ([]byte, error) {
		if n < 0 || n > size-hashLen-pos {
			return nil, io.ErrUnexpectedEOF
		}
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		pos += n
		return b, err
	}
	skip := func(n int64) error {
		if n < 0 || n > size-hashLen-pos {
			return io.ErrUnexpectedEOF
		}
		_, err := io.CopyN(io.Discard, r, n)
		pos += n
		return err
	}
	readByte := func() (byte, error) {
		if pos >= size-hashLen {
			return 0, io.ErrUnexpectedEOF
		}
		pos++
		return r.ReadByte()
	}
	// skipName reads through the next NUL and returns the number of bytes read.
	skipName := func() (int64, error) {
		for n := int64(1); ; n++ {
			b, err := readByte()
			if err != nil || b == 0 {
				return n, err
			}
		}
	}
	header, err := read(12)
	if err != nil {
		return "", err
	}
	version := binary.BigEndian.Uint32(header[4:8])
	if string(header[:4]) != "DIRC" || version < 2 || version > 4 {
		return "", errors.New("unsupported index format")
	}
	for i := binary.BigEndian.Uint32(header[8:]); i > 0; i-- {
		fixed := 40 + hashLen + 2 // stat data, object ID, flags
		b, err := read(fixed)
		if err != nil {
			return "", err
		}
		flags := binary.BigEndian.Uint16(b[fixed-2:])
		if version >= 3 && flags&0x4000 != 0 {
			if err := skip(2); err != nil {
				return "", err
			}
			fixed += 2
		}
		if version == 4 {
			// A variable-length integer, then the NUL-terminated suffix.
			for {
				b, err := readByte()
				if err != nil {
					return "", err
				}
				if b&0x80 == 0 {
					break
				}
			}
			if _, err := skipName(); err != nil {
				return "", err
			}
			continue
		}
		length := int64(flags & 0x0fff)
		if length == 0x0fff {
			if err := skip(length); err != nil {
				return "", err
			}
			n, err := skipName()
			if err != nil {
				return "", err
			}
			length += n - 1
			if err := skip((fixed+length+8)&^7 - fixed - length - 1); err != nil {
				return "", err
			}
			continue
		}
		// The name and one to eight NULs, to a multiple of eight bytes.
		if err := skip((fixed+length+8)&^7 - fixed); err != nil {
			return "", err
		}
	}
	for pos < size-hashLen {
		b, err := read(8)
		if err != nil {
			return "", err
		}
		if s := string(b[:4]); s == "link" || s == "sdir" {
			return s, nil
		}
		if err := skip(int64(binary.BigEndian.Uint32(b[4:]))); err != nil {
			return "", err
		}
	}
	return "", nil
}
