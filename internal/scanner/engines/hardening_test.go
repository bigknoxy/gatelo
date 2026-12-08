package engines

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type zent struct {
	name string
	mode fs.FileMode
	body string
}

func mkZipEnts(t *testing.T, ents []zent) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range ents {
		h := &zip.FileHeader{Name: e.name, Method: zip.Store}
		h.SetMode(e.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func ensureArchive(t *testing.T, arch string, b []byte, exe string) (*fixture, string, error) {
	t.Helper()
	f := newFixture(t, b)
	m := f.manager(t, arch, exe, sum(b), int64(len(b)), nil)
	p, err := m.Ensure(context.Background(), "eng")
	return f, p, err
}

func extractDirOf(f *fixture, b []byte) string { return filepath.Join(f.cache, "engines", sum(b)) }

// ---- finding 4: duplicate entries ----

func TestDuplicateEntriesRefused(t *testing.T) {
	cases := map[string][]byte{
		"dup file":    mkTar(t, []tent{{name: "bin/tool", body: "a"}, {name: "bin/tool", body: "b"}}),
		"dup symlink": mkTar(t, []tent{{name: "s", typ: tar.TypeSymlink, link: "x"}, {name: "s", typ: tar.TypeSymlink, link: "y"}, {name: "bin/tool", body: "a"}}),
		"dup dir":     mkTar(t, []tent{{name: "bin/", typ: tar.TypeDir}, {name: "bin/", typ: tar.TypeDir}, {name: "bin/tool", body: "a"}}),
		"dup hardlink": mkTar(t, []tent{{name: "bin/tool", body: "a"}, {name: "h", typ: tar.TypeLink, link: "bin/tool"},
			{name: "h", typ: tar.TypeLink, link: "bin/tool"}}),
		"dup after clean":  mkTar(t, []tent{{name: "bin/tool", body: "a"}, {name: "bin//./tool", body: "b"}}),
		"file then symlnk": mkTar(t, []tent{{name: "bin/tool", body: "a"}, {name: "bin/tool", typ: tar.TypeSymlink, link: "x"}}),
		"file then dir":    mkTar(t, []tent{{name: "bin/tool", body: "a"}, {name: "bin/tool/", typ: tar.TypeDir}}),
	}
	for n, b := range cases {
		t.Run(n, func(t *testing.T) {
			_, _, err := ensureArchive(t, "tar.gz", b, "bin/tool")
			if !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("want ErrUnsafeArchive, got %v", err)
			}
		})
	}
	zb := mkZipEnts(t, []zent{{"bin/tool", 0o755, "a"}, {"bin/tool", 0o755, "b"}})
	if _, _, err := ensureArchive(t, "zip", zb, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("zip dup: %v", err)
	}
}

// ---- finding 3: lock-file key handling ----

func TestParseLockKeyHandling(t *testing.T) {
	a := sum([]byte("a"))
	b := sum([]byte("b"))
	art := func(extra string) string {
		return fmt.Sprintf(`{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[{"os":"linux","arch":"amd64","url":"https://good.example/e","sha256":%q,"size":10,"archive":"none","executable":"e"%s}]}]}`, a, extra)
	}
	bad := map[string]string{
		"case variant url":     art(`,"URL":"https://evil.example/e"`),
		"case variant sha":     art(fmt.Sprintf(`,"Sha256":%q`, b)),
		"duplicate url":        art(`,"url":"https://evil.example/e"`),
		"duplicate sha":        art(fmt.Sprintf(`,"sha256":%q`, b)),
		"dup signature key":    art(`,"signature":{"scheme":"a","scheme":"b"}`),
		"case signature key":   art(`,"signature":{"Scheme":"a"}`),
		"top dup schema":       `{"schema_version":1,"schema_version":1,"engines":[]}`,
		"top case schema":      `{"Schema_Version":1,"engines":[]}`,
		"top case engines":     `{"schema_version":1,"ENGINES":[]}`,
		"top dup engines":      `{"schema_version":1,"engines":[],"engines":[]}`,
		"engine case name":     `{"schema_version":1,"engines":[{"Name":"e","version":"1","license":"MIT","artifacts":[]}]}`,
		"engine dup name":      `{"schema_version":1,"engines":[{"name":"e","name":"f","version":"1","license":"MIT","artifacts":[]}]}`,
		"unknown nested":       art(`,"surprise":1`),
		"unknown in signature": art(`,"signature":{"nope":1}`),
	}
	for n, js := range bad {
		if _, err := ParseLock([]byte(js), ParseOptions{}); !errors.Is(err, ErrInvalidLock) {
			t.Errorf("%s: want ErrInvalidLock, got %v", n, err)
		}
	}
	if _, err := ParseLock([]byte(art(`,"signature":{"scheme":"cosign","url":"https://x/y","identity":"me"}`)), ParseOptions{}); err != nil {
		t.Errorf("good lock with signature: %v", err)
	}
}

func TestParseLockValidation(t *testing.T) {
	sh := sum([]byte("a"))
	mk := func(url string, size int64, archive, exe string) string {
		return fmt.Sprintf(`{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[{"os":"linux","arch":"amd64","url":%q,"sha256":%q,"size":%d,"archive":%q,"executable":%q}]}]}`,
			url, sh, size, archive, exe)
	}
	const good = "https://example.com/e"
	bad := map[string]string{
		"userinfo":            mk("https://user:pw@example.com/e", 10, "none", "e"),
		"userinfo no pw":      mk("https://user@example.com/e", 10, "none", "e"),
		"empty host":          mk("https:///e", 10, "none", "e"),
		"no host":             mk("https://", 10, "none", "e"),
		"relative":            mk("/e", 10, "none", "e"),
		"http":                mk("http://example.com/e", 10, "none", "e"),
		"ftp":                 mk("ftp://example.com/e", 10, "none", "e"),
		"size zero":           mk(good, 0, "none", "e"),
		"size negative":       mk(good, -1, "none", "e"),
		"none above extract":  mk(good, DefaultMaxExtractBytes+1, "none", "e"),
		"targz above max":     mk(good, maxArtifactSize+1, "tar.gz", "e"),
		"zip above max":       mk(good, maxArtifactSize+1, "zip", "e"),
		"exe dotdot":          mk(good, 10, "tar.gz", "../e"),
		"exe nested dotdot":   mk(good, 10, "tar.gz", "a/../../e"),
		"exe absolute":        mk(good, 10, "zip", "/bin/e"),
		"exe windows abs":     mk(good, 10, "zip", `C:\e`),
		"exe none with slash": mk(good, 10, "none", "a/e"),
		"exe none dotdot":     mk(good, 10, "none", ".."),
		"exe none absolute":   mk(good, 10, "none", "/e"),
		"exe reserved":        mk(good, 10, "tar.gz", "bin/NUL"),
		"exe none reserved":   mk(good, 10, "none", "con.exe"),
		"exe empty":           mk(good, 10, "tar.gz", ""),
		"unknown archive":     mk(good, 10, "7z", "e"),
	}
	for n, js := range bad {
		if _, err := ParseLock([]byte(js), ParseOptions{}); !errors.Is(err, ErrInvalidLock) {
			t.Errorf("%s: want ErrInvalidLock, got %v", n, err)
		}
	}
	for n, js := range map[string]string{
		"none at extract cap": mk(good, DefaultMaxExtractBytes, "none", "e"),
		"targz at max":        mk(good, maxArtifactSize, "tar.gz", "bin/e"),
		"one byte":            mk(good, 1, "zip", "e.exe"),
	} {
		if _, err := ParseLock([]byte(js), ParseOptions{}); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	dup := `{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[]},{"name":"e","version":"1","license":"MIT","artifacts":[]}]}`
	if _, err := ParseLock([]byte(dup), ParseOptions{}); !errors.Is(err, ErrInvalidLock) {
		t.Errorf("duplicate engine: %v", err)
	}
	art := fmt.Sprintf(`{"os":"linux","arch":"amd64","url":%q,"sha256":%q,"size":10,"archive":"none","executable":"e"}`, good, sh)
	dp := `{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[` + art + `,` + art + `]}]}`
	if _, err := ParseLock([]byte(dp), ParseOptions{}); !errors.Is(err, ErrInvalidLock) {
		t.Errorf("duplicate platform: %v", err)
	}
}

func TestNewRejectsNoneLargerThanExtractLimit(t *testing.T) {
	b := []byte("raw-binary")
	f := newFixture(t, b)
	lockJS := fmt.Sprintf(`{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[{"os":"linux","arch":"amd64","url":%q,"sha256":%q,"size":%d,"archive":"none","executable":"e"}]}]}`,
		f.srv.URL+"/a", sum(b), len(b))
	l, err := ParseLock([]byte(lockJS), ParseOptions{AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(l, Options{CacheDir: f.cache, Platform: "linux/amd64", MaxExtractBytes: int64(len(b)) - 1, AllowInsecureLoopback: true})
	if err == nil {
		t.Fatal("New accepted a none artifact larger than the extract limit")
	}
	if f.hits.Load() != 0 {
		t.Error("server contacted")
	}
}

// ---- finding 6: names ----

func TestCleanArchivePathNames(t *testing.T) {
	bad := []string{"a:b", "dir/a:stream", ":x", "CON", "con", "Con.txt", "dir/NUL", "nul.tar.gz", "PRN", "aux.x", "COM1", "com9.exe",
		"LPT1", "lpt9.dll", "x/LPT5.txt", "a.", "a /b", "dir/b ", "x/...", "a/b.", "dir/AUX ", "COM1 .txt"}
	for _, n := range bad {
		if _, err := cleanArchivePath(n); !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("%q: want ErrUnsafeArchive, got %v", n, err)
		}
	}
	good := []string{"bin/tool", "console", "com10", "COM0", "LPT0", "a.b", ".hidden", "CONX/y", "nulx", "bin/auxiliary.txt", "a b/c"}
	for _, n := range good {
		if _, err := cleanArchivePath(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for n, b := range map[string][]byte{
		"tar colon":    mkTar(t, []tent{{name: "bin/a:b", body: "x"}}),
		"tar reserved": mkTar(t, []tent{{name: "bin/NUL.txt", body: "x"}}),
		"tar trailing": mkTar(t, []tent{{name: "bin/tool.", body: "x"}}),
		"tar space":    mkTar(t, []tent{{name: "bin /tool", body: "x"}}),
	} {
		if _, _, err := ensureArchive(t, "tar.gz", b, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("%s: %v", n, err)
		}
	}
	zb := mkZipEnts(t, []zent{{"bin/COM3", 0o755, "x"}})
	if _, _, err := ensureArchive(t, "zip", zb, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("zip reserved: %v", err)
	}
}

// ---- modes and entry types ----

func TestModesNormalised(t *testing.T) {
	tb := mkTar(t, []tent{
		{name: "bin/", typ: tar.TypeDir, mode: 0o777},
		{name: "bin/tool", body: "x", mode: 0o4777},
		{name: "ww", body: "x", mode: 0o666},
		{name: "sticky", body: "x", mode: 0o1777},
		{name: "sgid", body: "x", mode: 0o2755},
	})
	zb := mkZipEnts(t, []zent{
		{"bin/", fs.ModeDir | 0o777, ""},
		{"bin/tool", fs.ModeSetuid | 0o777, "x"},
		{"ww", 0o666, "x"},
		{"sticky", fs.ModeSticky | 0o777, "x"},
		{"sgid", fs.ModeSetgid | 0o755, "x"},
	})
	for n, c := range map[string]struct {
		arch string
		b    []byte
	}{"tar": {"tar.gz", tb}, "zip": {"zip", zb}} {
		t.Run(n, func(t *testing.T) {
			f, _, err := ensureArchive(t, c.arch, c.b, "bin/tool")
			if err != nil {
				t.Fatal(err)
			}
			root := extractDirOf(f, c.b)
			want := map[string]fs.FileMode{"bin": fs.ModeDir | 0o755, "bin/tool": 0o755, "ww": 0o644, "sticky": 0o755, "sgid": 0o755}
			if runtimeIsWindows() {
				return // Windows reports synthetic modes
			}
			for p, w := range want {
				fi, err := os.Lstat(filepath.Join(root, p))
				if err != nil {
					t.Fatal(err)
				}
				if fi.Mode() != w {
					t.Errorf("%s: mode %v want %v", p, fi.Mode(), w)
				}
			}
		})
	}
}

func TestZipEntryKinds(t *testing.T) {
	zb := mkZipEnts(t, []zent{
		{"bin/", fs.ModeDir | 0o755, ""},
		{"bin/tool", 0o755, "tool-body"},
		{"link", fs.ModeSymlink | 0o777, "bin/tool"},
		{"emptydir/", fs.ModeDir | 0o755, ""},
	})
	f, p, err := ensureArchive(t, "zip", zb, "bin/tool")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != "tool-body" {
		t.Errorf("content %q", got)
	}
	root := extractDirOf(f, zb)
	if fi, err := os.Stat(filepath.Join(root, "emptydir")); err != nil || !fi.IsDir() {
		t.Errorf("directory entry: %v %v", fi, err)
	}
	if tgt, err := os.Readlink(filepath.Join(root, "link")); err != nil || tgt != filepath.FromSlash("bin/tool") { // Windows reports the target with backslashes
		t.Errorf("symlink: %q %v", tgt, err)
	}
	// zip FIFO is refused.
	fb := mkZipEnts(t, []zent{{"p", fs.ModeNamedPipe | 0o644, ""}, {"bin/tool", 0o755, "x"}})
	if _, _, err := ensureArchive(t, "zip", fb, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("zip fifo: %v", err)
	}
	// zip symlink with oversize target is refused.
	lb := mkZipEnts(t, []zent{{"l", fs.ModeSymlink | 0o777, strings.Repeat("a/", 3000)}})
	if _, _, err := ensureArchive(t, "zip", lb, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("zip long symlink: %v", err)
	}
}

func TestTarSpecialEntriesRefused(t *testing.T) {
	for n, typ := range map[string]byte{"fifo": tar.TypeFifo, "char": tar.TypeChar, "block": tar.TypeBlock} {
		b := mkTar(t, []tent{{name: "dev", typ: typ}, {name: "bin/tool", body: "x"}})
		if _, _, err := ensureArchive(t, "tar.gz", b, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestHardlinks(t *testing.T) {
	good := mkTar(t, []tent{{name: "bin/tool", body: "body"}, {name: "bin/alias", typ: tar.TypeLink, link: "bin/tool"}})
	f, _, err := ensureArchive(t, "tar.gz", good, "bin/tool")
	if err != nil {
		t.Fatalf("valid hardlink: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(extractDirOf(f, good), "bin", "alias")); string(got) != "body" {
		t.Errorf("alias content %q", got)
	}
	bad := map[string][]byte{
		"to dir":     mkTar(t, []tent{{name: "d/", typ: tar.TypeDir}, {name: "h", typ: tar.TypeLink, link: "d"}, {name: "bin/tool", body: "x"}}),
		"to symlink": mkTar(t, []tent{{name: "s", typ: tar.TypeSymlink, link: "bin/tool"}, {name: "h", typ: tar.TypeLink, link: "s"}, {name: "bin/tool", body: "x"}}),
		"missing":    mkTar(t, []tent{{name: "h", typ: tar.TypeLink, link: "nothere"}, {name: "bin/tool", body: "x"}}),
		"later":      mkTar(t, []tent{{name: "h", typ: tar.TypeLink, link: "bin/tool"}, {name: "bin/tool", body: "x"}}),
		"dotdot":     mkTar(t, []tent{{name: "bin/tool", body: "x"}, {name: "h", typ: tar.TypeLink, link: "../bin/tool"}}),
	}
	for n, b := range bad {
		if _, _, err := ensureArchive(t, "tar.gz", b, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("%s: want ErrUnsafeArchive, got %v", n, err)
		}
	}
}

func TestExtractorUnderstatedSize(t *testing.T) {
	root := t.TempDir()
	x := newExtractor(root, 1000, 10)
	// Header claims 1 byte; the stream carries 5000.
	err := x.file("big", false, 1, bytes.NewReader(make([]byte, 5000)))
	if !errors.Is(err, ErrArchiveLimit) {
		t.Fatalf("want ErrArchiveLimit, got %v", err)
	}
	if fi, serr := os.Stat(filepath.Join(root, "big")); serr == nil && fi.Size() > 1001 {
		t.Errorf("wrote %d bytes past the cap", fi.Size())
	}
}

func TestZipUnderstatedSizeRefused(t *testing.T) {
	// A zip whose central directory understates the uncompressed size must
	// not extract more than the cap, and must not succeed.
	body := string(make([]byte, 5000))
	zb := mkZipEnts(t, []zent{{"bin/tool", 0o755, body}})
	// Patch the central-directory and local-header uncompressed sizes (stored
	// method: compressed == uncompressed == 5000 -> 10).
	size5000 := []byte{0x88, 0x13, 0x00, 0x00}
	if !bytes.Contains(zb, size5000) {
		t.Fatal("precondition: encoded size 5000 not found in zip, patch would be vacuous")
	}
	zb = bytes.ReplaceAll(zb, size5000, []byte{0x0a, 0x00, 0x00, 0x00})
	f := newFixture(t, zb)
	m := f.manager(t, "zip", "bin/tool", sum(zb), int64(len(zb)), func(o *Options) { o.MaxExtractBytes = 1000 })
	if _, err := m.Ensure(context.Background(), "eng"); err == nil {
		t.Fatal("understated zip size extracted successfully")
	}
	if ents, _ := os.ReadDir(filepath.Join(f.cache, "engines")); len(ents) != 0 {
		t.Errorf("tree left behind: %v", ents)
	}
}

// ---- download behaviour ----

func TestRedirectDowngradeRefused(t *testing.T) {
	b := goodTar(t)
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plainHits.Add(1); w.Write(b) }))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/a", http.StatusFound)
	}))
	defer tlsSrv.Close()
	f := &fixture{srv: tlsSrv, hits: &atomic.Int32{}, body: b, cache: filepath.Join(t.TempDir(), "c")}
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), func(o *Options) {
		o.AllowInsecureLoopback = false
		o.HTTPClient = tlsSrv.Client()
	})
	_, err := m.Ensure(context.Background(), "eng")
	if !errors.Is(err, ErrDownload) {
		t.Fatalf("want ErrDownload, got %v", err)
	}
	if plainHits.Load() != 0 {
		t.Error("plain-HTTP server was contacted after downgrade redirect")
	}
	cacheEmpty(t, f.cache)
}

func TestHTTPSRedirectFollowed(t *testing.T) {
	b := goodTar(t)
	var tlsHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()
	f := &fixture{srv: srv, hits: &atomic.Int32{}, body: b, cache: filepath.Join(t.TempDir(), "c")}
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), func(o *Options) {
		o.AllowInsecureLoopback = false
		o.HTTPClient = srv.Client()
	})
	if _, err := m.Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	if tlsHits.Load() != 2 {
		t.Errorf("hits=%d want 2", tlsHits.Load())
	}
}

func TestTooManyRedirectsRefused(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/a", http.StatusFound)
	}))
	defer srv.Close()
	b := goodTar(t)
	f := &fixture{srv: srv, hits: &atomic.Int32{}, body: b, cache: filepath.Join(t.TempDir(), "c")}
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	_, err := m.Ensure(context.Background(), "eng")
	if !errors.Is(err, ErrDownload) || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("want redirect ErrDownload, got %v", err)
	}
	if h := hits.Load(); h > 6 {
		t.Errorf("followed %d requests", h)
	}
	cacheEmpty(t, f.cache)
}

func TestFiveRedirectsStillOK(t *testing.T) {
	b := goodTar(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n < 5 { // 4 redirects, then content
			http.Redirect(w, r, "/a", http.StatusFound)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()
	f := &fixture{srv: srv, hits: &atomic.Int32{}, body: b, cache: filepath.Join(t.TempDir(), "c")}
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	if _, err := m.Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
}

func TestChunkedOversizeRefused(t *testing.T) {
	b := goodTar(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush() // forces chunked: no Content-Length
		w.Write(b)
		w.Write(make([]byte, 1<<20))
	}))
	defer srv.Close()
	f := &fixture{srv: srv, hits: &atomic.Int32{}, body: b, cache: filepath.Join(t.TempDir(), "c")}
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	_, err := m.Ensure(context.Background(), "eng")
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	cacheEmpty(t, f.cache)
}

func TestHTTPClientTLSVerificationKept(t *testing.T) {
	// A default client must reject a self-signed server.
	b := goodTar(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(b) }))
	defer srv.Close()
	f := &fixture{srv: srv, hits: &atomic.Int32{}, body: b, cache: filepath.Join(t.TempDir(), "c")}
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), func(o *Options) {
		o.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}
	})
	if _, err := m.Ensure(context.Background(), "eng"); !errors.Is(err, ErrDownload) {
		t.Fatalf("want ErrDownload, got %v", err)
	}
}

// ---- finding 5: manifest / planted tree ----

func TestPlantedTreeNotTrusted(t *testing.T) {
	b := goodTar(t)
	const goodExe = "#!/bin/sh\necho hi\n"
	cases := map[string]func(t *testing.T, dir string){
		"modified executable": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "bin", "tool"), []byte("EVIL"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"same-size modified executable": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "bin", "tool"), []byte("#!/bin/sh\necho ho\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"missing manifest": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, manifestName)); err != nil {
				t.Fatal(err)
			}
		},
		"corrupt manifest": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, manifestName), []byte("{not json"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"empty manifest": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, manifestName), []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"resized other file": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "README"), []byte("xxxxxxxx"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"deleted other file": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "README")); err != nil {
				t.Fatal(err)
			}
		},
		"extra file planted": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "bin", "extra"), []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"executable replaced by symlink": func(t *testing.T, dir string) {
			p := filepath.Join(dir, "bin", "tool")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../README", p); err != nil {
				t.Skip("symlinks unavailable: ", err)
			}
		},
		"tree without manifest or executable": func(t *testing.T, dir string) {
			os.RemoveAll(dir)
			if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "bin", "tool"), []byte("EVIL"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
	}
	for n, mutate := range cases {
		t.Run(n, func(t *testing.T) {
			f := newFixture(t, b)
			m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
			if _, err := m.Ensure(context.Background(), "eng"); err != nil {
				t.Fatal(err)
			}
			dir := extractDirOf(f, b)
			if _, err := os.Stat(filepath.Join(dir, manifestName)); err != nil {
				t.Fatalf("no manifest after extraction: %v", err)
			}
			mutate(t, dir)
			p, err := m.Ensure(context.Background(), "eng")
			if err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(p)
			if string(got) != goodExe {
				t.Fatalf("planted executable trusted: %q", got)
			}
			if _, err := os.Stat(filepath.Join(dir, manifestName)); err != nil {
				t.Errorf("manifest not rewritten: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "README")); err != nil {
				t.Errorf("tree not restored: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "bin", "extra")); err == nil {
				t.Error("extra file survived re-extraction")
			}
			if f.hits.Load() != 1 {
				t.Errorf("hits=%d: archive should have been reused", f.hits.Load())
			}
		})
	}
}

func TestIntactTreeNotReextracted(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	p, err := m.Ensure(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	// A marker next to the manifest that a re-extraction would remove.
	marker := filepath.Join(filepath.Dir(p), "..", manifestName)
	before, err := os.Stat(marker)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := m.Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(marker)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("intact tree was re-extracted")
	}
}

// ---- finding 2: locking ----

func TestAcquireRespectsContextInProcess(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	if err := os.MkdirAll(filepath.Join(f.cache, "locks"), 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err := m.acquire(context.Background(), sum(b))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = m.acquire(ctx, sum(b))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Error("acquire did not honour ctx promptly")
	}
	unlock()
	u2, err := m.acquire(context.Background(), sum(b))
	if err != nil {
		t.Fatalf("after unlock: %v", err)
	}
	u2()
	// Lock file is never deleted.
	if _, err := os.Stat(filepath.Join(f.cache, "locks", sum(b)+".lock")); err != nil {
		t.Errorf("lock file removed: %v", err)
	}
}

func TestHoldersDoNotShareAcrossDigests(t *testing.T) {
	f := newFixture(t, nil)
	m := f.manager(t, "none", "e", sum([]byte("x")), 1, nil)
	os.MkdirAll(filepath.Join(f.cache, "locks"), 0o700)
	u1, err := m.acquire(context.Background(), sum([]byte("1")))
	if err != nil {
		t.Fatal(err)
	}
	defer u1()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	u2, err := m.acquire(ctx, sum([]byte("2")))
	if err != nil {
		t.Fatalf("different digest blocked: %v", err)
	}
	u2()
}

// TestHelperHoldLock is not a test: it is the body of the helper process
// started by TestCrossProcessLock.
func TestHelperHoldLock(t *testing.T) {
	if os.Getenv("ENGINES_LOCK_HELPER") != "1" {
		return
	}
	m, err := New(&Lock{}, Options{CacheDir: os.Getenv("ENGINES_LOCK_CACHE")})
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	if _, err := m.acquire(ctx, os.Getenv("ENGINES_LOCK_SHA")); err != nil {
		fmt.Println("ERR", err)
		os.Exit(2)
	}
	cancel()
	fmt.Println("LOCKED")
	time.Sleep(2 * time.Minute)
	os.Exit(0)
}

func TestCrossProcessLock(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(filepath.Join(cache, "locks"), 0o700); err != nil {
		t.Fatal(err)
	}
	sha := sum([]byte("digest"))
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHoldLock$", "-test.v")
	cmd.Env = append(os.Environ(), "ENGINES_LOCK_HELPER=1", "ENGINES_LOCK_CACHE="+cache, "ENGINES_LOCK_SHA="+sha)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Watchdog: never leave the helper running, never hang the test.
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			cmd.Process.Kill()
		}
	}()
	defer func() { close(done); cmd.Process.Kill(); cmd.Wait() }()

	locked := false
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if sc.Text() == "LOCKED" {
			locked = true
			break
		}
		if strings.HasPrefix(sc.Text(), "ERR") {
			t.Fatalf("helper: %s", sc.Text())
		}
	}
	if !locked {
		t.Fatal("helper never reported LOCKED")
	}

	m, err := New(&Lock{}, Options{CacheDir: cache})
	if err != nil {
		t.Fatal(err)
	}
	// 1. While the helper is alive a second process must wait, not steal.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := m.acquire(ctx, sha); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock held by another process was acquired or failed oddly: %v", err)
	}
	// 2. Kill the holder without any cleanup: the lock must be released.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	unlock, err := m.acquire(ctx2, sha)
	if err != nil {
		t.Fatalf("lock not released after holder was killed: %v", err)
	}
	unlock()
}

func TestConcurrentEnsureWithCancelledContext(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.Ensure(ctx, "eng"); err == nil {
		t.Fatal("Ensure succeeded with a cancelled context")
	}
	if f.hits.Load() != 0 {
		t.Error("server contacted with cancelled ctx")
	}
}
