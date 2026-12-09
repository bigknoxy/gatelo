package engines

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// r13Server serves bodies by path and records the requests in order.
type r13Server struct {
	url    string
	cache  string
	mu     sync.Mutex
	bodies map[string][]byte
	hits   []string
}

func newR13Server(t *testing.T) *r13Server {
	t.Helper()
	s := &r13Server{bodies: map[string][]byte{}, cache: filepath.Join(t.TempDir(), "cache")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.hits = append(s.hits, r.URL.Path)
		b, ok := s.bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

func (s *r13Server) takeHits() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hits
	s.hits = nil
	return h
}

// file pins body as a set file served at /<dest>.
func (s *r13Server) file(dest, unpack string, body []byte) obj {
	s.bodies["/"+dest] = body
	return obj{"url": s.url + "/" + dest, "sha256": sum(body), "size": len(body), "unpack": unpack, "dest": dest}
}

// runtime pins a one-executable runtime served at /runtime.
func (s *r13Server) runtime(t *testing.T) obj {
	b := mkTar(t, []tent{{name: "bin/python3", body: "interp"}})
	s.bodies["/runtime"] = b
	return obj{"name": "python", "version": "3", "license": "PSF-2.0", "artifacts": []any{obj{
		"os": "linux", "arch": "amd64", "url": s.url + "/runtime", "sha256": sum(b), "size": len(b),
		"archive": "tar.gz", "executable": "bin/python3"}}}
}

func (s *r13Server) lock(t *testing.T, files ...obj) *Lock {
	t.Helper()
	list := []any{}
	for _, f := range files {
		list = append(list, f)
	}
	data, err := json.Marshal(obj{"schema_version": 2, "runtimes": []any{s.runtime(t)}, "engines": []any{obj{
		"name": "eng", "version": "1.2.3", "license": "MIT", "requires": []any{"python"},
		"artifacts": []any{obj{"os": "linux", "arch": "amd64", "kind": "file-set", "entry": "boot.py", "files": list}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLock(data, ParseOptions{AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (s *r13Server) options() Options {
	return Options{CacheDir: s.cache, Platform: "linux/amd64", AllowInsecureLoopback: true}
}

func (s *r13Server) manager(t *testing.T, files ...obj) *Manager {
	t.Helper()
	m, err := New(s.lock(t, files...), s.options())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// standard is a set with one file of each unpack method.
func (s *r13Server) standard(t *testing.T) []obj {
	return []obj{
		s.file("boot.py", "none", []byte("print()")),
		s.file("dep.whl", "wheel", mkZip(t, []tent{{name: "dep/__init__.py", body: "dep"}})),
		s.file("@scope/pkg", "npm", mkTar(t, []tent{{name: "package/", typ: tar.TypeDir},
			{name: "package/index.js", body: "js"}, {name: "package/copy.js", typ: tar.TypeLink, link: "package/index.js"}})),
	}
}

// noSetInstall asserts that only the runtime is installed and nothing is staged.
func noSetInstall(t *testing.T, s *r13Server, m *Manager) {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(s.cache, "engines"))
	if err != nil {
		t.Fatal(err)
	}
	runtimeSHA := m.lock.Runtimes[0].Artifacts[0].SHA256
	for _, e := range ents {
		if e.Name() != runtimeSHA {
			t.Errorf("install left behind: %s", e.Name())
		}
	}
	if staged, _ := os.ReadDir(filepath.Join(s.cache, "tmp")); len(staged) != 0 {
		t.Errorf("staging left behind: %v", staged)
	}
}

func readString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestR13ProvisionFileSet(t *testing.T) {
	s := newR13Server(t)
	m := s.manager(t, s.standard(t)...)
	p, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	a := &m.lock.Engines[0].Artifacts[0]
	runDir := filepath.Join(s.cache, "engines", m.lock.Runtimes[0].Artifacts[0].SHA256)
	dir := filepath.Join(s.cache, "engines", setKey(a))
	want := Provisioned{Version: "1.2.3", Dir: dir, Entry: filepath.Join(dir, "boot.py"),
		Interpreter: filepath.Join(runDir, "bin", "python3"), Runtimes: map[string]string{"python": runDir}}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got %#v\nwant %#v", p, want)
	}
	for rel, body := range map[string]string{"boot.py": "print()", "site/dep/__init__.py": "dep",
		"node_modules/@scope/pkg/index.js": "js", "node_modules/@scope/pkg/copy.js": "js"} {
		if got := readString(t, filepath.Join(dir, filepath.FromSlash(rel))); got != body {
			t.Errorf("%s: %q", rel, got)
		}
	}
	if err := verifySetTree(dir, setKey(a), "boot.py"); err != nil {
		t.Error(err)
	}
	s.takeHits()
	if again, err := m.Provision(context.Background(), "eng"); err != nil || !reflect.DeepEqual(again, want) {
		t.Errorf("second call: %#v %v", again, err)
	}
	if h := s.takeHits(); len(h) != 0 {
		t.Errorf("second call downloaded %v", h)
	}
}

func TestR13RelativeCacheDirGivesAbsolutePaths(t *testing.T) {
	s := newR13Server(t)
	l := s.lock(t, s.standard(t)...)
	t.Chdir(t.TempDir())
	o := s.options()
	o.CacheDir = "cache"
	m, err := New(l, o)
	if err != nil {
		t.Fatal(err)
	}
	p, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{p.Dir, p.Entry, p.Interpreter, p.Runtimes["python"]} {
		if !filepath.IsAbs(v) {
			t.Errorf("not absolute: %q", v)
		}
	}
}

func TestR13CorruptFileLeavesNoInstall(t *testing.T) {
	// Every position in dest order, including first and last.
	for _, dest := range []string{"@scope/pkg", "boot.py", "dep.whl"} {
		for name, corrupt := range map[string]func([]byte) []byte{
			"same size": func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)-1] ^= 1; return c },
			"short":     func(b []byte) []byte { return b[:len(b)-1] },
			"long":      func(b []byte) []byte { return append(append([]byte(nil), b...), 0) },
		} {
			t.Run(dest+"/"+name, func(t *testing.T) {
				s := newR13Server(t)
				files := s.standard(t)
				m := s.manager(t, files...)
				good := s.bodies["/"+dest]
				s.bodies["/"+dest] = corrupt(good)
				p, err := m.Provision(context.Background(), "eng")
				var ce *ChecksumError
				if !errors.As(err, &ce) && !errors.Is(err, ErrTooLarge) {
					t.Fatalf("got %#v %v", p, err)
				}
				noSetInstall(t, s, m)
				if _, err := os.Lstat(filepath.Join(s.cache, "archives", sum(good))); !os.IsNotExist(err) {
					t.Errorf("corrupt file cached: %v", err)
				}
				s.bodies["/"+dest] = good
				if _, err := m.Provision(context.Background(), "eng"); err != nil {
					t.Errorf("retry: %v", err)
				}
			})
		}
	}
}

func TestR13SetKeyIgnoresOrder(t *testing.T) {
	s := newR13Server(t)
	f := s.standard(t)
	m1 := s.manager(t, f[0], f[1], f[2])
	m2 := s.manager(t, f[2], f[1], f[0])
	k1, k2 := setKey(&m1.lock.Engines[0].Artifacts[0]), setKey(&m2.lock.Engines[0].Artifacts[0])
	if k1 != k2 {
		t.Fatalf("keys differ: %s %s", k1, k2)
	}
	if m2.lock.Engines[0].Artifacts[0].Files[0].Dest != "@scope/pkg" {
		t.Error("setKey reordered the lock")
	}
	p1, err := m1.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	s.takeHits()
	p2, err := m2.Provision(context.Background(), "eng")
	if err != nil || p1.Dir != p2.Dir || len(s.takeHits()) != 0 {
		t.Errorf("reordered set not reused: %v %s %s", err, p1.Dir, p2.Dir)
	}
	base := m1.lock.Engines[0].Artifacts[0]
	for name, mut := range map[string]func(*SetFile){
		"dest":   func(f *SetFile) { f.Dest += "x" },
		"sha256": func(f *SetFile) { f.SHA256 = r12SHA },
		"unpack": func(f *SetFile) { f.Unpack = UnpackWheel },
	} {
		a := base
		a.Files = append([]SetFile(nil), base.Files...)
		mut(&a.Files[0])
		if setKey(&a) == k1 {
			t.Errorf("key ignores %s", name)
		}
	}
}

func TestR13SameFilesOtherEntryShareInstall(t *testing.T) {
	s := newR13Server(t)
	m := s.manager(t, s.file("boot.py", "none", []byte("b")), s.file("main.py", "none", []byte("m")))
	p1, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(p1.Dir)
	if err != nil {
		t.Fatal(err)
	}
	s.takeHits()
	m.lock.Engines[0].Artifacts[0].Entry = "main.py"
	p2, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(p2.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || p2.Entry != filepath.Join(p1.Dir, "main.py") || len(s.takeHits()) != 0 {
		t.Errorf("install not shared: %s", p2.Entry)
	}
}

func TestR13NPMNeedsPackagePrefix(t *testing.T) {
	for name, ents := range map[string][]tent{
		"bare file":       {{name: "index.js", body: "x"}},
		"other directory": {{name: "package/a.js", body: "x"}, {name: "other/index.js", body: "x"}},
		"mixed roots":     {{name: "estree/a.js", body: "x"}, {name: "package/b.js", body: "x"}},
		"root dir only":   {{name: "estree/", typ: tar.TypeDir}},
		"empty tarball":   {},
		"absolute":        {{name: "/package/a.js", body: "x"}},
		"traversal first": {{name: "../package/a.js", body: "x"}},
		"hardlink out":    {{name: "package/a.js", body: "x"}, {name: "package/b.js", typ: tar.TypeLink, link: "other/a.js"}},
		"file as prefix":  {{name: "package", body: "x"}},
		"other dir entry": {{name: "other/", typ: tar.TypeDir}},
		"hardlink target": {{name: "package/a.js", body: "x"}, {name: "package/b.js", typ: tar.TypeLink, link: "a.js"}},
		"traversal":       {{name: "package/../x", body: "x"}},
		"symlink escape":  {{name: "package/l", typ: tar.TypeSymlink, link: "../x"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newR13Server(t)
			m := s.manager(t, s.file("boot.py", "none", []byte("b")), s.file("pkg", "npm", mkTar(t, ents)))
			if _, err := m.Provision(context.Background(), "eng"); !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("got %v", err)
			}
			noSetInstall(t, s, m)
		})
	}
}

// npm tarballs have one top-level directory: "package" normally, the package
// basename for DefinitelyTyped. Any single root is stripped.
func TestNPMSingleRootAnyName(t *testing.T) {
	for _, root := range []string{"package", "estree", "packages"} {
		t.Run(root, func(t *testing.T) {
			s := newR13Server(t)
			m := s.manager(t, s.file("boot.py", "none", []byte("b")),
				s.file("pkg", "npm", mkTar(t, []tent{
					{name: root + "/", typ: tar.TypeDir},
					{name: root + "/index.d.ts", body: "x"},
					{name: root + "/lib/a.js", body: "y"},
					{name: root + "/lib/b.js", typ: tar.TypeLink, link: root + "/lib/a.js"},
				})))
			p, err := m.Provision(context.Background(), "eng")
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"index.d.ts", "lib/a.js", "lib/b.js"} {
				if _, err := os.Stat(filepath.Join(p.Dir, "node_modules", "pkg", filepath.FromSlash(f))); err != nil {
					t.Errorf("%s: %v", f, err)
				}
			}
			if _, err := os.Stat(filepath.Join(p.Dir, "node_modules", "pkg", root)); err == nil {
				t.Errorf("root %q not stripped", root)
			}
		})
	}
}

func TestR13PathConflicts(t *testing.T) {
	whl := func(t *testing.T, name string) []byte { return mkZip(t, []tent{{name: name, body: name}}) }
	for name, files := range map[string]func(*testing.T, *r13Server) []obj{
		"two wheels, one file": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", whl(t, "m/x.py")), s.file("b.whl", "wheel", whl(t, "m/x.py"))}
		},
		"wheel file under wheel file": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", whl(t, "m")), s.file("b.whl", "wheel", whl(t, "m/x.py"))}
		},
		"verbatim file in the way of a wheel": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("site", "none", []byte("s")), s.file("z.whl", "wheel", whl(t, "x.py"))}
		},
		"wheel and verbatim file": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", whl(t, "x.py")), s.file("site/x.py", "none", []byte("s"))}
		},
		"npm directory is a verbatim file": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("node_modules/pkg", "none", []byte("s")),
				s.file("pkg", "npm", mkTar(t, []tent{{name: "package/a.js", body: "x"}}))}
		},
		"duplicate inside one wheel": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", mkZip(t, []tent{{name: "x", body: "1"}, {name: "x", body: "2"}}))}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newR13Server(t)
			m := s.manager(t, append(files(t, s), s.file("boot.py", "none", []byte("b")))...)
			if _, err := m.Provision(context.Background(), "eng"); !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("got %v", err)
			}
			noSetInstall(t, s, m)
		})
	}
}

func TestR13WheelsShareDirectories(t *testing.T) {
	s := newR13Server(t)
	whl := func(name string) []byte {
		return mkZip(t, []tent{{name: "ns/"}, {name: "ns/" + name, body: name}})
	}
	m := s.manager(t, s.file("boot.py", "none", []byte("b")), s.file("a.whl", "wheel", whl("a.py")), s.file("b.whl", "wheel", whl("b.py")))
	p, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	readString(t, filepath.Join(p.Dir, "site", "ns", "a.py"))
	readString(t, filepath.Join(p.Dir, "site", "ns", "b.py"))
}

func TestR13CapsCoverWholeSet(t *testing.T) {
	for name, mut := range map[string]func(*Options){
		"bytes":   func(o *Options) { o.MaxExtractBytes = 150 },
		"entries": func(o *Options) { o.MaxEntries = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			s := newR13Server(t)
			big := strings.Repeat("a", 100)
			l := s.lock(t, s.file("boot.py", "none", []byte("b")),
				s.file("a.whl", "wheel", mkZip(t, []tent{{name: "a", body: big}})),
				s.file("b.whl", "wheel", mkZip(t, []tent{{name: "b", body: big}})))
			// The runtime must fit the caps on its own.
			o := s.options()
			mut(&o)
			m, err := New(l, o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.Provision(context.Background(), "eng"); !errors.Is(err, ErrArchiveLimit) {
				t.Fatalf("got %v", err)
			}
			noSetInstall(t, s, m)
		})
	}
}

func TestR13NewChecksVerbatimSizeOfSet(t *testing.T) {
	s := newR13Server(t)
	l := s.lock(t, s.file("boot.py", "none", make([]byte, 60)), s.file("data", "none", make([]byte, 60)))
	o := s.options()
	o.MaxExtractBytes = 119
	if _, err := New(l, o); err == nil || !strings.Contains(err.Error(), "file set total 120 bytes, exceeding MaxExtractBytes 119") {
		t.Fatalf("got %v", err)
	}
	o.MaxExtractBytes = 120
	if _, err := New(l, o); err != nil {
		t.Fatal(err)
	}
}

func TestR13TamperedInstalledFile(t *testing.T) {
	for _, rel := range []string{"boot.py", "site/dep/__init__.py", "node_modules/@scope/pkg/index.js"} {
		t.Run(rel, func(t *testing.T) {
			s := newR13Server(t)
			m := s.manager(t, s.standard(t)...)
			p, err := m.Provision(context.Background(), "eng")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(p.Dir, filepath.FromSlash(rel))
			good := readString(t, path)
			// Same size and mode: only the digest can tell.
			if err := os.WriteFile(path, []byte(strings.Repeat("!", len(good))), 0o644); err != nil {
				t.Fatal(err)
			}
			key := filepath.Base(p.Dir)
			if err := verifySetTree(p.Dir, key, "boot.py"); err == nil || !strings.Contains(err.Error(), "digest") {
				t.Fatalf("verify: %v", err)
			}
			if _, err := m.Provision(context.Background(), "eng"); err != nil {
				t.Fatal(err)
			}
			if got := readString(t, path); got != good {
				t.Errorf("not reinstalled: %q", got)
			}
		})
	}
}

func TestR13TamperedCachedDownload(t *testing.T) {
	s := newR13Server(t)
	m := s.manager(t, s.standard(t)...)
	p, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	cached := filepath.Join(s.cache, "archives", sum([]byte("print()")))
	if err := os.WriteFile(cached, []byte("evil!()"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(p.Dir); err != nil {
		t.Fatal(err)
	}
	s.takeHits()
	if _, err := m.Provision(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	if got := readString(t, p.Entry); got != "print()" {
		t.Errorf("entry: %q", got)
	}
	if h := s.takeHits(); !reflect.DeepEqual(h, []string{"/boot.py"}) {
		t.Errorf("requests: %v", h)
	}
}

func TestR13RuntimeFirst(t *testing.T) {
	s := newR13Server(t)
	m := s.manager(t, s.standard(t)...)
	if _, err := m.Provision(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	want := []string{"/runtime", "/@scope/pkg", "/boot.py", "/dep.whl"}
	if h := s.takeHits(); !reflect.DeepEqual(h, want) {
		t.Errorf("requests: %v, want %v", h, want)
	}
}

func TestR13RuntimeFailureStopsEngine(t *testing.T) {
	s := newR13Server(t)
	m := s.manager(t, s.standard(t)...)
	delete(s.bodies, "/runtime")
	if _, err := m.Provision(context.Background(), "eng"); !errors.Is(err, ErrDownload) || !strings.Contains(err.Error(), `runtime "python"`) {
		t.Fatalf("got %v", err)
	}
	if h := s.takeHits(); !reflect.DeepEqual(h, []string{"/runtime"}) {
		t.Errorf("requests: %v", h)
	}
	cacheEmpty(t, s.cache)
}

func TestR13EnsureRejectsFileSet(t *testing.T) {
	s := newR13Server(t)
	m := s.manager(t, s.standard(t)...)
	_, err := m.Ensure(context.Background(), "eng")
	if !errors.Is(err, ErrFileSet) || !strings.Contains(err.Error(), "use Provision") {
		t.Fatalf("got %v", err)
	}
	if h := s.takeHits(); len(h) != 0 {
		t.Errorf("requests: %v", h)
	}
}

func TestR13ProvisionArchive(t *testing.T) {
	b := goodTar(t)
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	p, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	dir := extractDirOf(f, b)
	want := Provisioned{Version: "1.0.0", Dir: dir, Exe: filepath.Join(dir, "bin", "tool"), Runtimes: map[string]string{}}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got %#v\nwant %#v", p, want)
	}
	if exe, err := m.Ensure(context.Background(), "eng"); err != nil || exe != p.Exe {
		t.Errorf("Ensure: %q %v", exe, err)
	}
}

func TestR13FileSetWithoutRuntime(t *testing.T) {
	s := newR13Server(t)
	l := s.lock(t, s.standard(t)...)
	l.Engines[0].Requires = nil
	m, err := New(l, s.options())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Provision(context.Background(), "eng"); err == nil || !strings.Contains(err.Error(), "needs a required runtime") {
		t.Fatalf("got %v", err)
	}
	if h := s.takeHits(); len(h) != 0 {
		t.Errorf("requests: %v", h)
	}
}

func TestR13EntryMustBeVerbatim(t *testing.T) {
	for _, unpack := range []string{"wheel", "npm"} {
		r12Reject(t, `must be a file with unpack "none"`, func(d *r12Doc) { d.file(0)["unpack"] = unpack })
	}
}

func TestR13RequiresExactlyOneRuntime(t *testing.T) {
	r12Reject(t, "exactly one runtime", func(d *r12Doc) {
		other := obj{"name": "node", "version": "1", "license": "MIT", "artifacts": []any{r12Archive()}}
		d.root["runtimes"] = []any{d.runtime, other}
		d.engine["requires"] = []any{"python", "node"}
	})
	for _, v := range []any{[]any{}, nil} {
		r12Reject(t, "exactly one runtime", func(d *r12Doc) { d.engine["requires"] = v })
	}
}

func TestR13RuntimeCoversEnginePlatforms(t *testing.T) {
	r12Reject(t, `no artifact for platform "linux/amd64"`, func(d *r12Doc) { d.runtimeArt["arch"] = "arm64" })
	r12Reject(t, `no artifact for platform "darwin/arm64"`, func(d *r12Doc) {
		a := r12Archive()
		a["os"], a["arch"] = "darwin", "arm64"
		d.engine["artifacts"] = []any{d.set, a}
	})
}

func TestFoldCollisionsRefused(t *testing.T) {
	whl := func(t *testing.T, names ...string) []byte {
		var ents []tent
		for _, n := range names {
			ents = append(ents, tent{name: n, body: n})
		}
		return mkZip(t, ents)
	}
	for name, files := range map[string]func(*testing.T, *r13Server) []obj{
		"two wheels, file names differ by case": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", whl(t, "m/X.py")), s.file("b.whl", "wheel", whl(t, "m/x.py"))}
		},
		"two wheels, directory names differ by case": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", whl(t, "Pkg/a.py")), s.file("b.whl", "wheel", whl(t, "pkg/b.py"))}
		},
		"inside one wheel": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", whl(t, "readme", "README"))}
		},
		"verbatim file and wheel member": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("SITE/x", "none", []byte("s")), s.file("z.whl", "wheel", whl(t, "y.py"))}
		},
		"kelvin sign": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("a.whl", "wheel", whl(t, "k.py", "K.py"))}
		},
		"npm members differ by case": func(t *testing.T, s *r13Server) []obj {
			return []obj{s.file("pkg", "npm", mkTar(t, []tent{{name: "package/A.js", body: "x"}, {name: "package/a.js", body: "y"}}))}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newR13Server(t)
			m := s.manager(t, append(files(t, s), s.file("boot.py", "none", []byte("b")))...)
			if _, err := m.Provision(context.Background(), "eng"); !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("got %v", err)
			}
			noSetInstall(t, s, m)
		})
	}
}
