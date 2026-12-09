package engines

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrUnsafeArchive is returned when an archive entry would escape the
// destination or is otherwise disallowed.
var ErrUnsafeArchive = errors.New("unsafe archive")

// ErrArchiveLimit is returned when the extraction caps are exceeded.
var ErrArchiveLimit = errors.New("archive exceeds extraction limits")

func unsafe(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsafeArchive, fmt.Sprintf(format, a...))
}

// cleanArchivePath validates an entry name and returns it as a clean,
// slash-separated relative path. Absolute paths, ':' anywhere (drive letters,
// NTFS alternate data streams), backslashes, NULs, any ".." element, Windows
// reserved device names and components ending in a dot or space are refused
// on every platform, so an archive is accepted or refused identically
// everywhere.
func cleanArchivePath(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", unsafe("empty or NUL-containing path %q", name)
	}
	if strings.ContainsRune(name, '\\') {
		return "", unsafe("backslash in path %q", name)
	}
	if strings.ContainsRune(name, ':') {
		return "", unsafe("colon in path %q", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", unsafe("absolute path %q", name)
	}
	for _, el := range strings.Split(name, "/") {
		if el == ".." {
			return "", unsafe("path traversal in %q", name)
		}
	}
	c := path.Clean(name)
	if c == "." {
		return "", unsafe("path %q resolves to root", name)
	}
	for _, el := range strings.Split(c, "/") {
		if why := badComponent(el); why != "" {
			return "", unsafe("path %q: component %q is %s", name, el, why)
		}
	}
	return c, nil
}

// badComponent reports why a path component is not portable to Windows.
func badComponent(el string) string {
	if strings.HasSuffix(el, ".") || strings.HasSuffix(el, " ") {
		return "a name ending in a dot or space"
	}
	stem := el
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	up := strings.ToUpper(strings.TrimRight(stem, " "))
	switch up {
	case "CON", "PRN", "AUX", "NUL":
		return "a reserved device name"
	}
	if len(up) == 4 && (strings.HasPrefix(up, "COM") || strings.HasPrefix(up, "LPT")) && up[3] >= '1' && up[3] <= '9' {
		return "a reserved device name"
	}
	return ""
}

// checkLinkTarget accepts only relative targets where ".." appears solely as
// a leading prefix and never climbs above the extraction root from link's
// directory. Because parents are verified to be non-symlinks, the lexical
// check matches real resolution.
func checkLinkTarget(link, target string) error {
	if target == "" || strings.ContainsRune(target, 0) || strings.ContainsRune(target, '\\') ||
		strings.HasPrefix(target, "/") || strings.ContainsRune(target, ':') {
		return unsafe("symlink %q has absolute or invalid target %q", link, target)
	}
	parts := strings.Split(target, "/")
	depth := strings.Count(link, "/") // directories above the link
	seenName := false
	for _, p := range parts {
		switch p {
		case "", ".":
		case "..":
			if seenName {
				return unsafe("symlink %q target %q has '..' after a name", link, target)
			}
			depth--
			if depth < 0 {
				return unsafe("symlink %q target %q escapes destination", link, target)
			}
		default:
			seenName = true
		}
	}
	return nil
}

type extractor struct {
	root string
	// strip, if set, is a directory every tar member must be under; it is
	// removed from member names.
	strip string
	// autoStrip, with strip empty, makes the first tar member name the one
	// top-level directory every member must share (npm: "package", or the
	// package basename for DefinitelyTyped). inside counts members beneath it.
	autoStrip  bool
	inside     int
	maxBytes   int64
	maxEntries int
	bytes      int64
	entries    int
	created    map[string]bool
	seen       map[string]bool
	// fold, if set, is shared by every extractor of one file set and refuses
	// names that differ only by case; base is this extractor's root relative
	// to the set root.
	fold *foldSet
	base string
}

func newExtractor(root string, maxBytes int64, maxEntries int) *extractor {
	return &extractor{root: root, maxBytes: maxBytes, maxEntries: maxEntries, created: map[string]bool{}, seen: map[string]bool{}}
}

// within runs fn with an extractor rooted at the directory rel, creating it if
// needed. Archives installed into one tree may share directories; any other
// existing path conflicts. The new root confines names and link targets, the
// duplicate-name rule applies per archive, and the caps stay shared with x.
func (x *extractor) within(rel string, fn func(*extractor) error) error {
	dst, err := x.target(rel)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(dst)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(dst, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(dst, 0o755); err != nil {
			return err
		}
	case err != nil:
		return err
	case !fi.IsDir():
		return unsafe("%q conflicts with an existing entry", rel)
	}
	sub := newExtractor(dst, x.maxBytes, x.maxEntries)
	sub.bytes, sub.entries = x.bytes, x.entries
	sub.fold, sub.base = x.fold, path.Join(x.base, rel)
	err = fn(sub)
	x.bytes, x.entries = sub.bytes, sub.entries
	return err
}

// member cleans a tar member name or hardlink target and removes x.strip.
func (x *extractor) member(name string) (string, error) {
	rel, err := cleanArchivePath(name)
	if err != nil || x.strip == "" {
		return rel, err
	}
	rest, ok := strings.CutPrefix(rel, x.strip+"/")
	if !ok {
		return "", unsafe("entry %q is not under %q", name, x.strip+"/")
	}
	return rest, nil
}

func (x *extractor) count() error {
	x.entries++
	if x.entries > x.maxEntries {
		return fmt.Errorf("%w: more than %d entries", ErrArchiveLimit, x.maxEntries)
	}
	return nil
}

// claim registers an explicit entry name; any repeat (after cleaning) is
// refused whatever the entry types, as is the reserved manifest name.
func (x *extractor) claim(rel string) error {
	if rel == manifestName {
		return unsafe("entry %q uses a reserved name", rel)
	}
	if x.seen[rel] {
		return unsafe("duplicate entry %q", rel)
	}
	x.seen[rel] = true
	if x.fold != nil {
		return x.fold.add(path.Join(x.base, rel))
	}
	return nil
}

// createErr maps "already exists" (an implicit parent directory created by an
// earlier entry) to ErrUnsafeArchive.
func createErr(rel string, err error) error {
	if errors.Is(err, fs.ErrExist) {
		return unsafe("%q conflicts with an existing entry", rel)
	}
	return err
}

// target returns the absolute destination for a clean relative name after
// making sure no existing parent component is a symlink.
func (x *extractor) target(rel string) (string, error) {
	cur := x.root
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.Mkdir(cur, 0o755); err != nil {
				return "", err
			}
			if err := os.Chmod(cur, 0o755); err != nil {
				return "", err
			}
			continue
		}
		if err != nil {
			return "", err
		}
		if !fi.IsDir() {
			return "", unsafe("parent %q of %q is not a directory", p, rel)
		}
	}
	return filepath.Join(cur, parts[len(parts)-1]), nil
}

func (x *extractor) mkdir(rel string) error {
	if err := x.claim(rel); err != nil {
		return err
	}
	dst, err := x.target(rel)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(dst)
	if err == nil {
		if !fi.IsDir() {
			return unsafe("%q conflicts with existing non-directory", rel)
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(dst, 0o755); err != nil {
		return err
	}
	return os.Chmod(dst, 0o755)
}

func (x *extractor) file(rel string, exec bool, size int64, r io.Reader) error {
	if err := x.claim(rel); err != nil {
		return err
	}
	if size < 0 || size > x.maxBytes-x.bytes {
		return fmt.Errorf("%w: extracted bytes exceed %d", ErrArchiveLimit, x.maxBytes)
	}
	dst, err := x.target(rel)
	if err != nil {
		return err
	}
	perm := fs.FileMode(0o644)
	if exec {
		perm = 0o755
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return createErr(rel, err)
	}
	// Read at most the remaining budget plus one byte, so a header that
	// understates its size cannot inflate past the cap.
	remaining := x.maxBytes - x.bytes
	n, cerr := io.Copy(f, io.LimitReader(r, remaining+1))
	x.bytes += n
	if cerr == nil {
		cerr = f.Sync() // durable before the tree is renamed into place
	}
	if clErr := f.Close(); cerr == nil {
		cerr = clErr
	}
	if cerr != nil {
		return cerr
	}
	if x.bytes > x.maxBytes {
		return fmt.Errorf("%w: extracted bytes exceed %d", ErrArchiveLimit, x.maxBytes)
	}
	x.created[rel] = true
	return os.Chmod(dst, perm)
}

func (x *extractor) symlink(rel, target string) error {
	if err := x.claim(rel); err != nil {
		return err
	}
	if err := checkLinkTarget(rel, target); err != nil {
		return err
	}
	dst, err := x.target(rel)
	if err != nil {
		return err
	}
	return createErr(rel, os.Symlink(target, dst))
}

func (x *extractor) hardlink(rel, target string) error {
	if err := x.claim(rel); err != nil {
		return err
	}
	t, err := cleanArchivePath(target)
	if err != nil {
		return err
	}
	if !x.created[t] {
		return unsafe("hardlink %q target %q is not a previously extracted regular file", rel, t)
	}
	src, err := x.target(t)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(src); err != nil || !fi.Mode().IsRegular() {
		return unsafe("hardlink %q target %q is not a regular file", rel, t)
	}
	dst, err := x.target(rel)
	if err != nil {
		return err
	}
	if err := os.Link(src, dst); err != nil {
		return createErr(rel, err)
	}
	x.created[rel] = true
	return nil
}

func extractTarGz(r io.Reader, x *extractor) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			if x.autoStrip && x.inside == 0 {
				return unsafe("archive has no files under a top-level directory")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if err := x.count(); err != nil {
			return err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if x.autoStrip && x.strip == "" {
			if err := x.pickRoot(name, h.Typeflag); err != nil {
				return err
			}
		}
		if x.strip != "" && h.Typeflag == tar.TypeDir && name == x.strip {
			continue // the stripped directory is the extraction root
		}
		rel, err := x.member(name)
		if err != nil {
			return err
		}
		x.inside++
		switch h.Typeflag {
		case tar.TypeDir:
			err = x.mkdir(rel)
		case tar.TypeReg:
			err = x.file(rel, h.FileInfo().Mode()&0o111 != 0, h.Size, tr)
		case tar.TypeSymlink:
			err = x.symlink(rel, h.Linkname)
		case tar.TypeLink:
			target := h.Linkname
			if x.strip != "" {
				if target, err = x.member(target); err != nil {
					return err
				}
			}
			err = x.hardlink(rel, target)
		default:
			err = unsafe("entry %q has disallowed type %q", h.Name, string(h.Typeflag))
		}
		if err != nil {
			return err
		}
	}
}

// pickRoot fixes x.strip from the first tar member: its first path element,
// which must be a directory (the member itself, or a parent of it).
func (x *extractor) pickRoot(name string, typ byte) error {
	rel, err := cleanArchivePath(name)
	if err != nil {
		return err
	}
	root, _, nested := strings.Cut(rel, "/")
	if !nested && typ != tar.TypeDir {
		return unsafe("entry %q is not under a top-level directory", name)
	}
	x.strip = root
	return nil
}

func extractZip(r io.ReaderAt, size int64, x *extractor) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return err
	}
	if len(zr.File) > x.maxEntries {
		return fmt.Errorf("%w: more than %d entries", ErrArchiveLimit, x.maxEntries)
	}
	for _, zf := range zr.File {
		if err := x.count(); err != nil {
			return err
		}
		rel, err := cleanArchivePath(strings.TrimSuffix(zf.Name, "/"))
		if err != nil {
			return err
		}
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			err = x.mkdir(rel)
		case mode.IsRegular():
			var rc io.ReadCloser
			if rc, err = zf.Open(); err == nil {
				err = x.file(rel, mode&0o111 != 0, int64(zf.UncompressedSize64), rc) // #nosec G115 -- a size past MaxInt64 wraps negative and file() rejects it
				rc.Close()
			}
		case mode&fs.ModeSymlink != 0:
			var rc io.ReadCloser
			if zf.UncompressedSize64 > 4096 {
				err = unsafe("symlink %q target too long", zf.Name)
			} else if rc, err = zf.Open(); err == nil {
				var b []byte
				b, err = io.ReadAll(io.LimitReader(rc, 4097))
				rc.Close()
				if err == nil {
					err = x.symlink(rel, string(b))
				}
			}
		default:
			err = unsafe("entry %q has disallowed mode %v", zf.Name, mode)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
