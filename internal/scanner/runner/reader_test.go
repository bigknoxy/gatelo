package runner

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readerTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range map[string]string{
		"a.js":        "one",
		"sub/b.js":    "two",
		"sub/big.js":  strings.Repeat("x", 100),
		"sub/c d.js":  "space",
		"sub/e%20.js": "percent",
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestFileReaderReadsRegularFiles(t *testing.T) {
	root := readerTree(t)
	r, err := NewFileReader(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for rel, want := range map[string]string{"a.js": "one", "sub/b.js": "two", "sub/c d.js": "space", "sub/e%20.js": "percent"} {
		got, info, err := r.Read(rel, 1<<20)
		if err != nil || string(got) != want || info == nil || !info.Mode().IsRegular() {
			t.Fatalf("Read(%q) = %q, %v, %v; want %q", rel, got, info, err, want)
		}
	}
}

func TestFileReaderTooLarge(t *testing.T) {
	root := readerTree(t)
	r, err := NewFileReader(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, err := r.Read("sub/big.js", 99); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if got, _, err := r.Read("sub/big.js", 100); err != nil || len(got) != 100 {
		t.Fatalf("a file of exactly max bytes: %d bytes, %v", len(got), err)
	}
}

func TestFileReaderRefusesLinksAndBadPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	root := readerTree(t)
	outside := filepath.Join(t.TempDir(), "secret.js")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink(outside, filepath.Join(root, "leaf.js")))             // leaf link outside
	must(os.Symlink("a.js", filepath.Join(root, "inner.js")))             // leaf link inside
	must(os.Symlink(filepath.Dir(outside), filepath.Join(root, "dirln"))) // ancestor link outside
	must(os.Symlink("sub", filepath.Join(root, "subln")))                 // ancestor link inside
	r, err := NewFileReader(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, rel := range []string{"leaf.js", "inner.js", "dirln/secret.js", "subln/b.js", "../x.js", "/etc/passwd", "sub", "missing.js", "A.js"} {
		if got, _, err := r.Read(rel, 1<<20); err == nil {
			t.Errorf("Read(%q) = %q, want an error", rel, got)
		}
	}
}

func TestFileReaderRefusesFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs")
	}
	root := readerTree(t)
	if err := mkfifo(filepath.Join(root, "pipe.js")); err != nil {
		t.Skip("cannot make a FIFO:", err)
	}
	r, err := NewFileReader(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, err := r.Read("pipe.js", 1<<20); err == nil {
		t.Fatal("a FIFO was read")
	}
}
