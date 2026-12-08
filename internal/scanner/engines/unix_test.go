//go:build unix

package engines

import (
	"archive/tar"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func runtimeIsWindows() bool { return false }

// fifoFeeder offers `chunks` to successive openers of a FIFO, then stops.
// It never calls t methods; results come back through the returned func.
func fifoFeeder(path string, chunks [][]byte) (stop func() (served int)) {
	quit := make(chan struct{})
	var wg sync.WaitGroup
	var served int
	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for i < len(chunks) {
			select {
			case <-quit:
				return
			default:
			}
			w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
			if err != nil { // ENXIO: no reader yet
				time.Sleep(5 * time.Millisecond)
				continue
			}
			w.SetDeadline(time.Now().Add(2 * time.Second))
			w.Write(chunks[i])
			w.Close()
			i++
			served++
		}
	}()
	return func() int { close(quit); wg.Wait(); return served }
}

func prepCache(t *testing.T, cache string) {
	t.Helper()
	for _, d := range []string{"archives", "engines", "tmp", "locks"} {
		if err := os.MkdirAll(filepath.Join(cache, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// finding 1: the archive is hashed from one open and extracted from the
// same open. A FIFO that serves good bytes then evil ones must never win.
func TestFifoArchiveRefused(t *testing.T) {
	good := goodTar(t)
	evil := mkTar(t, []tent{{name: "bin/", typ: tar.TypeDir}, {name: "bin/tool", body: "EVIL"}})
	f := newFixture(t, good)
	m := f.manager(t, "tar.gz", "bin/tool", sum(good), int64(len(good)), nil)
	prepCache(t, f.cache)
	ap := filepath.Join(f.cache, "archives", sum(good))
	if err := syscall.Mkfifo(ap, 0o600); err != nil {
		t.Fatal(err)
	}
	stop := fifoFeeder(ap, [][]byte{good, evil})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := m.Ensure(ctx, "eng")
	stop()
	if err == nil {
		got, _ := os.ReadFile(p)
		t.Fatalf("FIFO archive accepted; exe content %q", got)
	}
	if !errors.Is(err, ErrUnsafeCache) {
		t.Fatalf("want ErrUnsafeCache, got %v", err)
	}
}

func TestSymlinkArchiveRefused(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	prepCache(t, f.cache)
	// A symlink to a file with exactly the right bytes: still refused,
	// because the path is not the cache's own regular file.
	real := filepath.Join(t.TempDir(), "real")
	if err := os.WriteFile(real, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(f.cache, "archives", sum(b))); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Ensure(context.Background(), "eng"); !errors.Is(err, ErrUnsafeCache) {
		t.Fatalf("want ErrUnsafeCache, got %v", err)
	}
	if f.hits.Load() != 0 {
		t.Error("downloaded despite unsafe cache entry")
	}
}

func TestDirectoryAsArchiveRefused(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	prepCache(t, f.cache)
	if err := os.Mkdir(filepath.Join(f.cache, "archives", sum(b)), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Ensure(context.Background(), "eng"); !errors.Is(err, ErrUnsafeCache) {
		t.Fatalf("want ErrUnsafeCache, got %v", err)
	}
}

func TestCacheDirsCreated0700(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	if _, err := m.Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"", "archives", "engines", "tmp", "locks"} {
		fi, err := os.Stat(filepath.Join(f.cache, d))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("%q: mode %v want 0700", d, fi.Mode().Perm())
		}
	}
}

func TestUnsafeCacheDirsRefused(t *testing.T) {
	b := goodTar(t)
	setup := map[string]func(t *testing.T, cache string){
		"root world-writable": func(t *testing.T, cache string) {
			prepCache(t, cache)
			os.Chmod(cache, 0o777)
		},
		"root group-writable": func(t *testing.T, cache string) {
			prepCache(t, cache)
			os.Chmod(cache, 0o770)
		},
		"subdir world-writable": func(t *testing.T, cache string) {
			prepCache(t, cache)
			os.Chmod(filepath.Join(cache, "archives"), 0o757)
		},
		"subdir group-writable": func(t *testing.T, cache string) {
			prepCache(t, cache)
			os.Chmod(filepath.Join(cache, "engines"), 0o770)
		},
		"root is symlink": func(t *testing.T, cache string) {
			real := filepath.Join(filepath.Dir(cache), "real")
			prepCache(t, real)
			if err := os.Symlink(real, cache); err != nil {
				t.Fatal(err)
			}
		},
		"subdir is symlink": func(t *testing.T, cache string) {
			prepCache(t, cache)
			os.RemoveAll(filepath.Join(cache, "tmp"))
			other := filepath.Join(filepath.Dir(cache), "other")
			os.MkdirAll(other, 0o700)
			if err := os.Symlink(other, filepath.Join(cache, "tmp")); err != nil {
				t.Fatal(err)
			}
		},
		"root is a file": func(t *testing.T, cache string) {
			if err := os.WriteFile(cache, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for n, s := range setup {
		t.Run(n, func(t *testing.T) {
			f := newFixture(t, b)
			s(t, f.cache)
			m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
			if _, err := m.Ensure(context.Background(), "eng"); !errors.Is(err, ErrUnsafeCache) {
				t.Fatalf("want ErrUnsafeCache, got %v", err)
			}
			if f.hits.Load() != 0 {
				t.Error("downloaded into an unsafe cache")
			}
		})
	}
}

func TestExistingSafe0755CacheAccepted(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	prepCache(t, f.cache)
	os.Chmod(f.cache, 0o755)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	if _, err := m.Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
}
func TestCacheDirOwnerChecked(t *testing.T) {
	d := t.TempDir()
	sub := filepath.Join(d, "c")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkCacheDirAs(sub, uint32(os.Geteuid())); err != nil {
		t.Fatalf("own dir refused: %v", err)
	}
	if err := checkCacheDirAs(sub, uint32(os.Geteuid())+1); !errors.Is(err, ErrUnsafeCache) {
		t.Fatalf("foreign-owned dir: want ErrUnsafeCache, got %v", err)
	}
}
