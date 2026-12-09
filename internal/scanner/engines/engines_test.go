package engines

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// wantPerm is the permission Stat reports for a file extracted with the unix
// permission unix. Windows has no permission bits for these: a writable file
// always reports 0666, so the unix expectation cannot hold there.
func wantPerm(unix os.FileMode) os.FileMode {
	if runtime.GOOS == "windows" {
		return 0o666
	}
	return unix
}

type tent struct {
	name, link string
	typ        byte
	body       string
	mode       int64
}

func mkTar(t *testing.T, ents []tent) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o755
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: mode, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func mkZip(t *testing.T, ents []tent) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range ents {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(0o755)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	zw.Close()
	return buf.Bytes()
}

type fixture struct {
	srv   *httptest.Server
	hits  *atomic.Int32
	body  []byte
	cache string
}

func newFixture(t *testing.T, body []byte) *fixture {
	t.Helper()
	f := &fixture{hits: &atomic.Int32{}, body: body, cache: filepath.Join(t.TempDir(), "cache")}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		w.Write(f.body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func (f *fixture) manager(t *testing.T, archive, exe, sha string, size int64, mut func(*Options)) *Manager {
	t.Helper()
	lock := map[string]any{"schema_version": 1, "engines": []any{map[string]any{
		"name": "eng", "version": "1.0.0", "license": "MIT",
		"artifacts": []any{map[string]any{
			"os": "linux", "arch": "amd64", "url": f.srv.URL + "/a",
			"sha256": sha, "size": size, "archive": archive, "executable": exe,
		}},
	}}}
	data, _ := json.Marshal(lock)
	l, err := ParseLock(data, ParseOptions{AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{CacheDir: f.cache, Platform: "linux/amd64", AllowInsecureLoopback: true}
	if mut != nil {
		mut(&o)
	}
	m, err := New(l, o)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func goodTar(t *testing.T) []byte {
	return mkTar(t, []tent{{name: "bin/", typ: tar.TypeDir}, {name: "bin/tool", body: "#!/bin/sh\necho hi\n"}, {name: "README", body: "x", mode: 0o600}})
}

func cacheEmpty(t *testing.T, cache string) {
	t.Helper()
	for _, d := range []string{"archives", "engines", "tmp"} {
		ents, _ := os.ReadDir(filepath.Join(cache, d))
		if len(ents) != 0 {
			t.Errorf("cache/%s not empty: %v", d, ents)
		}
	}
}

func TestEnsureSuccess(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	p, err := m.Ensure(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != wantPerm(0o755) {
		t.Fatalf("exe: %v %v", fi, err)
	}
	if fi, _ := os.Stat(filepath.Join(filepath.Dir(p), "..", "README")); fi.Mode().Perm() != wantPerm(0o644) {
		t.Errorf("README perm %v", fi.Mode().Perm())
	}
	// second call: cached, no new download
	if _, err := m.Ensure(context.Background(), "eng"); err != nil || f.hits.Load() != 1 {
		t.Fatalf("err=%v hits=%d", err, f.hits.Load())
	}
}

func TestEnsureZipAndNone(t *testing.T) {
	zb := mkZip(t, []tent{{name: "tool.exe", body: "MZ"}})
	f := newFixture(t, zb)
	if _, err := f.manager(t, "zip", "tool.exe", sum(zb), int64(len(zb)), nil).Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	raw := []byte("raw-binary")
	f2 := newFixture(t, raw)
	p, err := f2.manager(t, "none", "tool", sum(raw), int64(len(raw)), nil).Ensure(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != wantPerm(0o755) {
		t.Errorf("perm %v", fi.Mode().Perm())
	}
}

func TestHashMismatchRefused(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum([]byte("other")), int64(len(b)), nil)
	_, err := m.Ensure(context.Background(), "eng")
	var ce *ChecksumError
	if !errors.As(err, &ce) {
		t.Fatalf("want ChecksumError, got %v", err)
	}
	cacheEmpty(t, f.cache)
}

func TestOversizeRefused(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b))-5, nil)
	if _, err := m.Ensure(context.Background(), "eng"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	cacheEmpty(t, f.cache)
}

func TestCorruptedCacheRefetched(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	if _, err := m.Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	ap := filepath.Join(f.cache, "archives", sum(b))
	if err := os.WriteFile(ap, []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := m.Ensure(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	if f.hits.Load() != 2 {
		t.Errorf("hits=%d want 2", f.hits.Load())
	}
	if got, _ := hashFile(ap); got != sum(b) {
		t.Error("archive not restored")
	}
	if _, err := os.Stat(p); err != nil {
		t.Error(err)
	}
}

func TestUnsafeArchives(t *testing.T) {
	// Each case gets the absolute path of a sentinel directory outside the
	// cache so symlink-to-absolute cases can point at something real.
	cases := map[string]func(sentinel string) []byte{
		"tar traversal":        func(string) []byte { return mkTar(t, []tent{{name: "../evil", body: "x"}}) },
		"tar nested traversal": func(string) []byte { return mkTar(t, []tent{{name: "a/../../evil", body: "x"}}) },
		"tar deep traversal":   func(string) []byte { return mkTar(t, []tent{{name: "../../../evil", body: "x"}}) },
		"tar absolute":         func(string) []byte { return mkTar(t, []tent{{name: "/etc/evil", body: "x"}}) },
		"tar symlink escape": func(string) []byte {
			return mkTar(t, []tent{{name: "l", typ: tar.TypeSymlink, link: "../../etc/passwd"}})
		},
		"tar symlink absolute": func(string) []byte {
			return mkTar(t, []tent{{name: "l", typ: tar.TypeSymlink, link: "/etc/passwd"}})
		},
		"tar symlink via dot": func(string) []byte {
			return mkTar(t, []tent{{name: "l1", typ: tar.TypeSymlink, link: "."}, {name: "l1/l2", typ: tar.TypeSymlink, link: "../x"}})
		},
		// dotdot elements after a symlink name are plain traversal.
		"tar dotdot after symlink name": func(string) []byte {
			return mkTar(t, []tent{{name: "l", typ: tar.TypeSymlink, link: "."}, {name: "l/../../evil", body: "x"}})
		},
		// True write-through cases: a symlink entry followed by a file below it.
		"tar write through absolute symlink": func(sentinel string) []byte {
			return mkTar(t, []tent{{name: "a", typ: tar.TypeSymlink, link: sentinel}, {name: "a/evil", body: "x"}})
		},
		"tar write through absolute symlink to /tmp/x": func(string) []byte {
			return mkTar(t, []tent{{name: "a", typ: tar.TypeSymlink, link: "/tmp/x"}, {name: "a/evil", body: "x"}})
		},
		"tar write through parent symlink": func(string) []byte {
			return mkTar(t, []tent{{name: "a", typ: tar.TypeSymlink, link: ".."}, {name: "a/evil", body: "x"}})
		},
		"tar write through in-root symlink": func(string) []byte {
			return mkTar(t, []tent{{name: "d/", typ: tar.TypeDir}, {name: "a", typ: tar.TypeSymlink, link: "d"}, {name: "a/evil", body: "x"}})
		},
		"tar hardlink escape": func(string) []byte { return mkTar(t, []tent{{name: "h", typ: tar.TypeLink, link: "/etc/passwd"}}) },
		"tar device":          func(string) []byte { return mkTar(t, []tent{{name: "dev", typ: tar.TypeChar}}) },
		"zip traversal":       func(string) []byte { return mkZip(t, []tent{{name: "../evil", body: "x"}}) },
		"zip absolute":        func(string) []byte { return mkZip(t, []tent{{name: "/evil", body: "x"}}) },
		"zip backslash":       func(string) []byte { return mkZip(t, []tent{{name: `..\evil`, body: "x"}}) },
		"zip write through symlink": func(string) []byte {
			return mkZipEnts(t, []zent{{name: "a", mode: fs.ModeSymlink | 0o777, body: ".."}, {name: "a/evil", mode: 0o755, body: "x"}})
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			arch := "tar.gz"
			if name[:3] == "zip" {
				arch = "zip"
			}
			root := t.TempDir()
			sentinel := filepath.Join(root, "sentinel")
			if err := os.Mkdir(sentinel, 0o755); err != nil {
				t.Fatal(err)
			}
			b := mk(sentinel)
			f := newFixture(t, b)
			f.cache = filepath.Join(root, "cache")
			m := f.manager(t, arch, "bin/tool", sum(b), int64(len(b)), nil)
			_, err := m.Ensure(context.Background(), "eng")
			if !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("want ErrUnsafeArchive, got %v", err)
			}
			// Everywhere an escaping entry could really land: the stage
			// parent (cache/tmp), the cache root, and the directory above.
			for _, p := range []string{
				filepath.Join(f.cache, "tmp", "evil"), filepath.Join(f.cache, "evil"),
				filepath.Join(root, "evil"), filepath.Join(sentinel, "evil"),
				filepath.Join(f.cache, "tmp", "x"), filepath.Join(f.cache, "x"),
			} {
				if _, serr := os.Lstat(p); serr == nil {
					t.Errorf("file escaped to %s", p)
				}
			}
			if ents, _ := os.ReadDir(sentinel); len(ents) != 0 {
				t.Errorf("sentinel dir modified: %v", ents)
			}
			if ents, _ := os.ReadDir(filepath.Join(f.cache, "engines")); len(ents) != 0 {
				t.Errorf("partial extraction left behind: %v", ents)
			}
			if ents, _ := os.ReadDir(filepath.Join(f.cache, "tmp")); len(ents) != 0 {
				t.Errorf("stage left behind: %v", ents)
			}
		})
	}
}

func TestExtractLimits(t *testing.T) {
	b := mkTar(t, []tent{{name: "bin/tool", body: string(make([]byte, 5000))}})
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), func(o *Options) { o.MaxExtractBytes = 1000 })
	if _, err := m.Ensure(context.Background(), "eng"); !errors.Is(err, ErrArchiveLimit) {
		t.Fatalf("bytes: %v", err)
	}
	b2 := mkTar(t, []tent{{name: "a", body: "1"}, {name: "b", body: "2"}, {name: "bin/tool", body: "3"}})
	f2 := newFixture(t, b2)
	m2 := f2.manager(t, "tar.gz", "bin/tool", sum(b2), int64(len(b2)), func(o *Options) { o.MaxEntries = 2 })
	if _, err := m2.Ensure(context.Background(), "eng"); !errors.Is(err, ErrArchiveLimit) {
		t.Fatalf("entries: %v", err)
	}
}

func TestUnsupportedPlatform(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), func(o *Options) { o.Platform = "plan9/386" })
	_, err := m.Ensure(context.Background(), "eng")
	if !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("got %v", err)
	}
	t.Log(err)
	if _, err := m.Ensure(context.Background(), "nope"); !errors.Is(err, ErrEngineNotFound) {
		t.Fatalf("got %v", err)
	}
}

func lockJSON(extra, url string) string {
	return fmt.Sprintf(`{"schema_version":1,%s"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[{"os":"linux","arch":"amd64","url":%q,"sha256":%q,"size":10,"archive":"none","executable":"e"}]}]}`,
		extra, url, sum([]byte("x")))
}

func TestParseLockStrict(t *testing.T) {
	good := lockJSON("", "https://example.com/e")
	if _, err := ParseLock([]byte(good), ParseOptions{}); err != nil {
		t.Fatalf("good lock: %v", err)
	}
	bad := map[string]string{
		"http url":             lockJSON("", "http://example.com/e"),
		"http loopback no opt": lockJSON("", "http://127.0.0.1:1/e"),
		"file url":             lockJSON("", "file:///etc/passwd"),
		"unknown field":        lockJSON(`"surprise":1,`, "https://example.com/e"),
		"uppercase sha":        `{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[{"os":"linux","arch":"amd64","url":"https://x/e","sha256":"` + "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789" + `","size":1,"archive":"none","executable":"e"}]}]}`,
		"short sha":            `{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[{"os":"linux","arch":"amd64","url":"https://x/e","sha256":"abc","size":1,"archive":"none","executable":"e"}]}]}`,
		"bad schema":           `{"schema_version":2,"engines":[]}`,
		"trailing":             good + `{}`,
	}
	for n, c := range bad {
		if _, err := ParseLock([]byte(c), ParseOptions{}); !errors.Is(err, ErrInvalidLock) {
			t.Errorf("%s: want ErrInvalidLock, got %v", n, err)
		}
	}
	if _, err := ParseLock([]byte(lockJSON("", "http://127.0.0.1:1/e")), ParseOptions{AllowInsecureLoopback: true}); err != nil {
		t.Errorf("loopback opt: %v", err)
	}
}

func TestRepoLockFileValid(t *testing.T) {
	l, err := LoadLock("../../../engines.lock", ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e := l.Engine("gitleaks")
	if e == nil || e.Version != "8.30.1" || e.License != "MIT" {
		t.Fatalf("gitleaks entry: %+v", e)
	}
	got := map[string]bool{}
	for _, a := range e.Artifacts {
		got[a.OS+"/"+a.Arch] = true
		if !strings.Contains(a.URL, "/v"+e.Version+"/") {
			t.Errorf("url does not match version: %s", a.URL)
		}
	}
	for _, p := range []string{"linux/amd64", "linux/arm64", "darwin/arm64", "darwin/amd64", "windows/amd64"} {
		if !got[p] {
			t.Errorf("no artifact for %s", p)
		}
	}
}

func TestNonHTTPSDownloadRefused(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), func(o *Options) { o.AllowInsecureLoopback = false })
	// Lock parsed with loopback allowed, manager without: must still refuse.
	if _, err := m.Ensure(context.Background(), "eng"); err == nil {
		t.Fatal("expected refusal")
	}
	if f.hits.Load() != 0 {
		t.Error("server was contacted")
	}
}

func TestConcurrentEnsure(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	var wg sync.WaitGroup
	paths := make([]string, 16)
	errs := make([]error, 16)
	for i := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// separate managers share only the cache dir
			mm := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
			paths[i], errs[i] = mm.Ensure(context.Background(), "eng")
		}()
	}
	_ = m
	wg.Wait()
	for i := range paths {
		if errs[i] != nil || paths[i] != paths[0] {
			t.Fatalf("%d: %v %q", i, errs[i], paths[i])
		}
	}
	if got, _ := os.ReadFile(paths[0]); string(got) != "#!/bin/sh\necho hi\n" {
		t.Errorf("content: %q", got)
	}
	if f.hits.Load() != 1 {
		t.Errorf("downloads=%d want 1", f.hits.Load())
	}
	ents, _ := os.ReadDir(filepath.Join(f.cache, "tmp"))
	if len(ents) != 0 {
		t.Errorf("tmp leftovers: %v", ents)
	}
}

// The pinned Go toolchain archive holds about 17k entries; the default cap
// must leave room for it and its growth across releases.
func TestDefaultMaxEntriesFitsGoToolchain(t *testing.T) {
	if DefaultMaxEntries < 40000 {
		t.Fatalf("DefaultMaxEntries = %d, want >= 40000 to extract the Go toolchain", DefaultMaxEntries)
	}
}
