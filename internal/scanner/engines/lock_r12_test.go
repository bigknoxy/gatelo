package engines

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode"
)

type obj = map[string]any

var r12SHA = strings.Repeat("a", 64)

func r12Archive() obj {
	return obj{"os": "linux", "arch": "amd64", "url": "https://example.com/a.tar.gz",
		"sha256": r12SHA, "size": 10, "archive": "tar.gz", "executable": "bin/tool"}
}

func r12File(dest, unpack string) obj {
	return obj{"url": "https://example.com/f", "sha256": r12SHA, "size": 10, "unpack": unpack, "dest": dest}
}

// r12Doc is a valid schema 2 lock with its inner objects exposed for mutation.
type r12Doc struct {
	root, engine, set, runtime, runtimeArt obj
	files                                  []any
}

func newR12Doc() *r12Doc {
	d := &r12Doc{}
	d.files = []any{r12File("boot.py", "none"), r12File("pkg/bandit.whl", "wheel")}
	d.set = obj{"os": "linux", "arch": "amd64", "kind": "file-set", "files": d.files, "entry": "boot.py"}
	d.engine = obj{"name": "bandit", "version": "1", "license": "MIT",
		"requires": []any{"python"}, "artifacts": []any{d.set}}
	d.runtimeArt = r12Archive()
	d.runtime = obj{"name": "python", "version": "3", "license": "PSF-2.0", "artifacts": []any{d.runtimeArt}}
	d.root = obj{"schema_version": 2, "engines": []any{d.engine}, "runtimes": []any{d.runtime}}
	return d
}

func (d *r12Doc) setFiles(files ...any) { d.files = files; d.set["files"] = files }

// addRuntimePlatform gives the runtime an artifact for one more platform.
func (d *r12Doc) addRuntimePlatform(os, arch string) {
	a := r12Archive()
	a["os"], a["arch"] = os, arch
	d.runtime["artifacts"] = []any{d.runtimeArt, a}
}

func (d *r12Doc) file(i int) obj { return d.files[i].(obj) }

func (d *r12Doc) parse(t *testing.T) (*Lock, error) {
	t.Helper()
	data, err := json.Marshal(d.root)
	if err != nil {
		t.Fatal(err)
	}
	return ParseLock(data, ParseOptions{})
}

// r12Reject applies mut to a valid document and wants a failure mentioning want.
func r12Reject(t *testing.T, want string, mut func(*r12Doc)) {
	t.Helper()
	d := newR12Doc()
	mut(d)
	_, err := d.parse(t)
	if !errors.Is(err, ErrInvalidLock) {
		t.Fatalf("want ErrInvalidLock (%s), got %v", want, err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not mention %q", err, want)
	}
}

func TestR12Schema1Unchanged(t *testing.T) {
	const doc = `{"schema_version":1,"engines":[{"name":"e","version":"1","license":"MIT","artifacts":[
	{"os":"linux","arch":"amd64","url":"https://x/e","sha256":"` +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
		`","size":10,"archive":"zip","executable":"bin/e","signature":{"scheme":"s","url":"u","identity":"i"}}]}]}`
	got, err := ParseLock([]byte(doc), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := &Lock{SchemaVersion: 1, Engines: []Engine{{Name: "e", Version: "1", License: "MIT", Artifacts: []Artifact{{
		OS: "linux", Arch: "amd64", URL: "https://x/e", SHA256: r12SHA, Size: 10, Archive: ArchiveZip, Executable: "bin/e",
		Signature: &Signature{Scheme: "s", URL: "u", Identity: "i"},
	}}}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	if _, err := ParseLock([]byte(`{"schema_version":1,"engines":[]}`), ParseOptions{}); err != nil {
		t.Errorf("empty schema 1 lock: %v", err)
	}
}

func TestR12Schema1RejectsSchema2Keys(t *testing.T) {
	art := `"os":"linux","arch":"amd64","url":"https://x/e","sha256":"` + r12SHA + `","size":1,"archive":"zip","executable":"e"`
	doc := func(root, engine, artifact string) string {
		return `{"engines":[{"name":"e","version":"1","license":"MIT",` + engine + `"artifacts":[{` + art + artifact + `}]}]` + root + `,"schema_version":1}`
	}
	if _, err := ParseLock([]byte(doc("", "", "")), ParseOptions{}); err != nil {
		t.Fatal(err)
	}
	for key, d := range map[string]string{
		"runtimes": doc(`,"runtimes":[]`, "", ""),
		"requires": doc("", `"requires":[],`, ""),
		"kind":     doc("", "", `,"kind":"archive"`),
		"files":    doc("", "", `,"files":[]`),
		"entry":    doc("", "", `,"entry":""`),
	} {
		_, err := ParseLock([]byte(d), ParseOptions{})
		if !errors.Is(err, ErrInvalidLock) || !strings.Contains(err.Error(), `unknown key "`+key+`"`) {
			t.Errorf("%s: got %v", key, err)
		}
	}
}

func TestR12ValidSchema2(t *testing.T) {
	d := newR12Doc()
	d.setFiles(d.files[0], d.files[1], r12File("@scope/pkg", "npm"))
	d.engine["artifacts"] = []any{d.set, obj{"os": "darwin", "arch": "arm64", "kind": "archive",
		"url": "https://x/e", "sha256": r12SHA, "size": 1, "archive": "zip", "executable": "e"}}
	d.addRuntimePlatform("darwin", "arm64")
	l, err := d.parse(t)
	if err != nil {
		t.Fatal(err)
	}
	e := l.Engine("bandit")
	if e == nil || !reflect.DeepEqual(e.Requires, []string{"python"}) {
		t.Fatalf("engine: %#v", e)
	}
	a := e.Artifacts[0]
	if a.Kind != KindFileSet || a.Entry != "boot.py" || len(a.Files) != 3 {
		t.Fatalf("artifact: %#v", a)
	}
	want := SetFile{URL: "https://example.com/f", SHA256: r12SHA, Size: 10, Unpack: UnpackWheel, Dest: "pkg/bandit.whl"}
	if a.Files[1] != want {
		t.Errorf("file: %#v", a.Files[1])
	}
	if l.Runtime("python") == nil || l.Runtime("bandit") != nil {
		t.Error("Runtime lookup")
	}
	if l.Engine("python") != nil {
		t.Error("a runtime must not be selectable as an engine")
	}
}

func TestR12RequiresMissingRuntime(t *testing.T) {
	r12Reject(t, "requires unknown runtime", func(d *r12Doc) { d.engine["requires"] = []any{"node"} })
	r12Reject(t, "requires unknown runtime", func(d *r12Doc) { delete(d.root, "runtimes") })
	// Another engine is not a runtime.
	r12Reject(t, "requires unknown runtime", func(d *r12Doc) { d.engine["requires"] = []any{"bandit"} })
	r12Reject(t, "twice", func(d *r12Doc) { d.engine["requires"] = []any{"python", "python"} })
}

func TestR12RuntimeWithRequires(t *testing.T) {
	for _, req := range [][]any{{"python"}, {"go"}, {}} {
		r12Reject(t, "a runtime cannot have requires", func(d *r12Doc) {
			other := obj{"name": "go", "version": "1", "license": "BSD-3-Clause", "artifacts": []any{}}
			d.root["runtimes"] = []any{d.runtime, other}
			d.runtime["requires"] = req
		})
	}
}

func TestR12RuntimeFileSet(t *testing.T) {
	r12Reject(t, "runtime artifact must be of kind", func(d *r12Doc) { d.runtime["artifacts"] = []any{d.set} })
}

func TestR12RuntimeNames(t *testing.T) {
	r12Reject(t, "already used by a runtime", func(d *r12Doc) {
		d.engine["name"] = "python"
		delete(d.engine, "requires")
	})
	r12Reject(t, "duplicate runtime", func(d *r12Doc) { d.root["runtimes"] = []any{d.runtime, d.runtime} })
	r12Reject(t, "bad name", func(d *r12Doc) { d.runtime["name"] = "Py" })
	r12Reject(t, "empty license", func(d *r12Doc) { d.runtime["license"] = " " })
	r12Reject(t, "sha256", func(d *r12Doc) { d.runtimeArt["sha256"] = "x" })
}

func TestR12BadDest(t *testing.T) {
	for _, bad := range []string{
		"", ".", "..", "../x", "a/../x", "a/..", "/x", `a\b`, `\x`, "C:/x", "c:x", "./x", "a/./b", "x//y", "x/",
		"a\nb", "a\x1b[31m", "a\u202eb", "a\x00b", "CON", "a./b", ".engine-manifest.json", strings.Repeat("a", maxDestLen+1),
	} {
		d := newR12Doc()
		d.file(1)["dest"] = bad
		if _, err := d.parse(t); !errors.Is(err, ErrInvalidLock) || !strings.Contains(err.Error(), "dest") {
			t.Errorf("dest %q: got %v", bad, err)
		}
		// The entry check must not be what rejects it.
		d = newR12Doc()
		d.file(0)["dest"], d.set["entry"] = bad, bad
		if _, err := d.parse(t); !errors.Is(err, ErrInvalidLock) || !strings.Contains(err.Error(), "files[0]: dest") {
			t.Errorf("entry dest %q: got %v", bad, err)
		}
	}
	for _, good := range []string{"x", "a/b/c.py", "..a", "a..b", "@scope/pkg", strings.Repeat("a", maxDestLen)} {
		d := newR12Doc()
		d.file(1)["dest"] = good
		if _, err := d.parse(t); err != nil {
			t.Errorf("dest %q: %v", good, err)
		}
	}
}

func TestR12DuplicateDest(t *testing.T) {
	r12Reject(t, "duplicate dest", func(d *r12Doc) { d.file(1)["dest"] = "boot.py" })
	r12Reject(t, "duplicate dest", func(d *r12Doc) { d.file(1)["dest"] = "Boot.py" })
}

func TestR12SetNeedsTwoFiles(t *testing.T) {
	r12Reject(t, "a file set needs", func(d *r12Doc) { d.setFiles(d.files[0]) })
	r12Reject(t, "a file set needs", func(d *r12Doc) { d.setFiles() })
	r12Reject(t, "a file set needs", func(d *r12Doc) { delete(d.set, "files") })
}

func TestR12Entry(t *testing.T) {
	r12Reject(t, "entry required", func(d *r12Doc) { delete(d.set, "entry") })
	r12Reject(t, "entry required", func(d *r12Doc) { d.set["entry"] = "" })
	for _, e := range []string{"other.py", "Boot.py", "./boot.py", "pkg"} {
		r12Reject(t, "is not the dest of any file", func(d *r12Doc) { d.set["entry"] = e })
	}
}

func TestR12SizeCaps(t *testing.T) {
	for _, n := range []int64{0, -1, maxSetFileSize + 1, 1<<63 - 1} {
		r12Reject(t, "out of range", func(d *r12Doc) { d.file(1)["size"] = n })
	}
	set := func(unpack string, sizes ...int64) *r12Doc {
		d := newR12Doc()
		var fs []any
		for i, n := range sizes {
			f := r12File(string(rune('a'+i)), unpack)
			f["size"] = n
			if i == 0 {
				f["unpack"] = "none" // the entry must be a verbatim file
			}
			fs = append(fs, f)
		}
		d.setFiles(fs...)
		d.set["entry"] = "a"
		return d
	}
	if _, err := set("wheel", maxSetFileSize, maxSetSize-maxSetFileSize).parse(t); err != nil {
		t.Errorf("set at the cap: %v", err)
	}
	if _, err := set("wheel", maxSetFileSize, maxSetSize-maxSetFileSize, 1).parse(t); err == nil || !strings.Contains(err.Error(), "file set size exceeds") {
		t.Errorf("set over the cap: %v", err)
	}
	if _, err := set("none", maxSetPlainSize-1, 1).parse(t); err != nil {
		t.Errorf("verbatim files at the cap: %v", err)
	}
	if _, err := set("none", maxSetPlainSize, 1).parse(t); err == nil || !strings.Contains(err.Error(), `unpack "none" files exceeds`) {
		t.Errorf("verbatim files over the cap: %v", err)
	}
}

func TestR12SetFileFields(t *testing.T) {
	r12Reject(t, "sha256", func(d *r12Doc) { d.file(1)["sha256"] = strings.Repeat("A", 64) })
	r12Reject(t, "sha256", func(d *r12Doc) { delete(d.file(1), "sha256") })
	r12Reject(t, "only https", func(d *r12Doc) { d.file(1)["url"] = "http://example.com/f" })
	r12Reject(t, "url must have a host", func(d *r12Doc) { delete(d.file(1), "url") })
	r12Reject(t, "unknown unpack", func(d *r12Doc) { d.file(1)["unpack"] = "zip" })
	r12Reject(t, "unknown unpack", func(d *r12Doc) { delete(d.file(1), "unpack") })
}

func TestR12Kind(t *testing.T) {
	r12Reject(t, "unknown artifact kind", func(d *r12Doc) { d.set["kind"] = "fileset" })
	r12Reject(t, "unknown artifact kind", func(d *r12Doc) { d.runtimeArt["kind"] = "Archive" })
	for _, v := range []any{"", nil, 1, []any{}, obj{}} {
		r12Reject(t, "", func(d *r12Doc) { d.runtimeArt["kind"] = v })
	}
	for k, v := range map[string]any{"url": "https://x/e", "sha256": r12SHA, "size": 1, "archive": "zip", "executable": "e"} {
		r12Reject(t, "is not allowed for kind", func(d *r12Doc) { d.set[k] = v })
	}
	r12Reject(t, "is not allowed for kind", func(d *r12Doc) { d.runtimeArt["entry"] = "x" })
	r12Reject(t, "is not allowed for kind", func(d *r12Doc) { d.runtimeArt["files"] = []any{} })
}

func TestR12UnknownKeys(t *testing.T) {
	for name, pick := range map[string]func(*r12Doc) obj{
		"root":             func(d *r12Doc) obj { return d.root },
		"engine":           func(d *r12Doc) obj { return d.engine },
		"file-set":         func(d *r12Doc) obj { return d.set },
		"set file":         func(d *r12Doc) obj { return d.file(0) },
		"runtime":          func(d *r12Doc) obj { return d.runtime },
		"runtime artifact": func(d *r12Doc) obj { return d.runtimeArt },
		"signature": func(d *r12Doc) obj {
			s := obj{}
			d.set["signature"] = s
			return s
		},
	} {
		t.Run(name, func(t *testing.T) {
			r12Reject(t, `unknown key "surprise"`, func(d *r12Doc) { pick(d)["surprise"] = 1 })
		})
	}
	r12Reject(t, `unknown key "Dest"`, func(d *r12Doc) { d.file(0)["Dest"] = "x" })
	// Objects where a plain value belongs.
	r12Reject(t, "", func(d *r12Doc) { d.engine["requires"] = []any{obj{"x": 1}} })
	dup := `{"schema_version":2,"engines":[],"runtimes":[],"runtimes":[]}`
	if _, err := ParseLock([]byte(dup), ParseOptions{}); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Errorf("duplicate key: %v", err)
	}
}

func TestR12UnknownSchema(t *testing.T) {
	for _, n := range []int{0, 3, -1} {
		r12Reject(t, "unsupported schema_version", func(d *r12Doc) { d.root["schema_version"] = n })
	}
	r12Reject(t, "unsupported schema_version", func(d *r12Doc) { delete(d.root, "schema_version") })
	r12Reject(t, "requires at least one engine", func(d *r12Doc) { d.root["engines"] = []any{} })
}

func TestR12ErrorsAreBoundedAndClean(t *testing.T) {
	evil := "\x1b[31m\n\u202e\u009b" + strings.Repeat("Z", 100000)
	long := strings.Repeat("z", 100000) // passes the name pattern
	muts := map[string]func(*r12Doc){
		"key":     func(d *r12Doc) { d.root[evil] = 1 },
		"nested":  func(d *r12Doc) { d.root["schema_version"] = obj{evil: obj{evil: 1}} },
		"name":    func(d *r12Doc) { d.engine["name"] = evil },
		"long":    func(d *r12Doc) { d.engine["name"] = long; delete(d.engine, "license") },
		"require": func(d *r12Doc) { d.engine["requires"] = []any{evil} },
		"os":      func(d *r12Doc) { d.set["os"] = evil },
		"os dup": func(d *r12Doc) {
			d.set["os"] = long
			d.engine["artifacts"] = []any{d.set, d.set}
		},
		"kind":    func(d *r12Doc) { d.set["kind"] = evil },
		"entry":   func(d *r12Doc) { d.set["entry"] = evil },
		"dest":    func(d *r12Doc) { d.file(1)["dest"] = evil },
		"unpack":  func(d *r12Doc) { d.file(1)["unpack"] = evil },
		"url":     func(d *r12Doc) { d.file(1)["url"] = "ftp://h/" + long },
		"bad url": func(d *r12Doc) { d.file(1)["url"] = evil },
		"archive": func(d *r12Doc) { d.runtimeArt["archive"] = evil },
		"exe":     func(d *r12Doc) { d.runtimeArt["executable"] = "../" + evil },
		"number":  func(d *r12Doc) { d.file(1)["size"] = json.Number(strings.Repeat("9", 100000)) },
	}
	for name, mut := range muts {
		d := newR12Doc()
		mut(d)
		_, err := d.parse(t)
		if !errors.Is(err, ErrInvalidLock) {
			t.Errorf("%s: want ErrInvalidLock, got %.200v", name, err)
			continue
		}
		msg := err.Error()
		if len(msg) > 1000 {
			t.Errorf("%s: message is %d bytes", name, len(msg))
		}
		if i := strings.IndexFunc(msg, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }); i >= 0 {
			t.Errorf("%s: raw control character in %.200q", name, msg)
		}
	}
}

func TestR12ForbiddenKeyPresence(t *testing.T) {
	set := func(d *r12Doc) obj { return d.set }
	archive := func(d *r12Doc) obj { return d.runtimeArt }
	engineArchive := func(d *r12Doc) obj {
		a := r12Archive()
		a["os"] = "darwin"
		d.engine["artifacts"] = []any{d.set, a}
		d.addRuntimePlatform("darwin", "amd64")
		return a
	}
	runtime := func(d *r12Doc) obj { return d.runtime }
	for _, c := range []struct {
		name, key, want string
		pick            func(*r12Doc) obj
		zero            any
	}{
		{"runtime", "requires", "a runtime cannot have requires", runtime, []any{}},
		{"runtime artifact", "files", "is not allowed for kind", archive, []any{}},
		{"runtime artifact", "entry", "is not allowed for kind", archive, ""},
		{"engine archive", "files", "is not allowed for kind", engineArchive, []any{}},
		{"engine archive", "entry", "is not allowed for kind", engineArchive, ""},
		{"file set", "url", "is not allowed for kind", set, ""},
		{"file set", "sha256", "is not allowed for kind", set, ""},
		{"file set", "size", "is not allowed for kind", set, 0},
		{"file set", "archive", "is not allowed for kind", set, ""},
		{"file set", "executable", "is not allowed for kind", set, ""},
	} {
		for kind, v := range map[string]any{"null": nil, "zero": c.zero} {
			t.Run(c.name+"/"+c.key+"/"+kind, func(t *testing.T) {
				r12Reject(t, c.want, func(d *r12Doc) { c.pick(d)[c.key] = v })
			})
		}
	}
	// The mutation helper itself must leave a valid document.
	d := newR12Doc()
	engineArchive(d)
	if _, err := d.parse(t); err != nil {
		t.Fatal(err)
	}
	// Empty containers and other empty values are keys too.
	for _, v := range []any{"", 0, []any{}, obj{}} {
		r12Reject(t, "", func(d *r12Doc) { d.runtime["requires"] = v })
	}
}

func TestR12DestPrefixConflict(t *testing.T) {
	pair := func(a, b string) *r12Doc {
		d := newR12Doc()
		d.setFiles(r12File(a, "none"), r12File(b, "none"))
		d.set["entry"] = a
		return d
	}
	for _, c := range [][2]string{{"a", "a/b"}, {"a/b", "a"}, {"a/b", "a/b/c/d"}, {"x/y/z", "x/y"}} {
		if _, err := pair(c[0], c[1]).parse(t); !errors.Is(err, ErrInvalidLock) || !strings.Contains(err.Error(), "inside the dest") {
			t.Errorf("%q: got %v", c, err)
		}
	}
	for _, c := range [][2]string{{"a", "ab"}, {"ab", "a"}, {"a/b", "a/bc"}, {"a/b", "a/c"}, {"a.py", "a/b"}} {
		if _, err := pair(c[0], c[1]).parse(t); err != nil {
			t.Errorf("%q: %v", c, err)
		}
	}
}

func TestR12DestPrefixConflictFolded(t *testing.T) {
	for _, c := range [][2]string{{"A", "a/b"}, {"a/b", "A"}, {"a", "A/b"}} {
		r12Reject(t, "inside the dest", func(d *r12Doc) {
			d.setFiles(r12File(c[0], "none"), r12File(c[1], "none"))
			d.set["entry"] = c[0]
		})
	}
}

func TestNestedNPMDestInsideNodeModules(t *testing.T) {
	npm := func(dests ...string) *r12Doc {
		d := newR12Doc()
		files := make([]any, 0, len(dests))
		for _, p := range dests {
			files = append(files, r12File(p, "npm"))
		}
		d.setFiles(files...)
		d.set["entry"] = "embedded:x.cjs"
		return d
	}
	for _, c := range [][]string{
		{"a", "a/node_modules/b"},
		{"@s/a", "@s/a/node_modules/@t/b", "@s/a/node_modules/c"},
		{"a", "a/node_modules/b", "a/node_modules/b/node_modules/c"},
	} {
		if _, err := npm(c...).parse(t); err != nil {
			t.Errorf("%q: %v", c, err)
		}
	}
	for _, c := range [][]string{
		{"a", "a/lib"},
		{"a", "a/node_modules"},
		{"a", "a/xnode_modules/b"},
		{"a", "a/node_modules/b", "a/node_modules/b/lib"},
		{"A", "a/node_modules/b"},
	} {
		d := npm(c...)
		if _, err := d.parse(t); err == nil || !strings.Contains(err.Error(), "inside the dest") && !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("%q: got %v", c, err)
		}
	}
	// Only npm files may nest: a plain file never sits under another dest.
	d := newR12Doc()
	d.setFiles(r12File("a", "npm"), r12File("a/node_modules/b", "none"))
	d.set["entry"] = "embedded:x.cjs"
	if _, err := d.parse(t); err == nil {
		t.Error("none file nested under npm dest must be rejected")
	}
}
