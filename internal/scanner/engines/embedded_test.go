package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const embeddedBody = "import sys\nsys.exit(0)\n"

// registerTestEntry registers an entry for one test and removes it afterwards.
func registerTestEntry(t *testing.T, name, file string, body []byte) {
	t.Helper()
	if err := registerEmbeddedEntry(name, file, body); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unregisterEmbeddedEntry(name) })
}

// embeddedManager is a manager whose engine "eng" has a set of wheels and npm
// packages only and the entry "embedded:eng".
func embeddedManager(t *testing.T, s *r13Server, entry string) *Manager {
	t.Helper()
	files := []obj{
		s.file("dep.whl", "wheel", mkZip(t, []tent{{name: "dep/__init__.py", body: "dep"}})),
		s.file("other.whl", "wheel", mkZip(t, []tent{{name: "other/__init__.py", body: "other"}})),
	}
	list := []any{}
	for _, f := range files {
		list = append(list, f)
	}
	data, err := json.Marshal(obj{"schema_version": 2, "runtimes": []any{s.runtime(t)}, "engines": []any{obj{
		"name": "eng", "version": "1.2.3", "license": "MIT", "requires": []any{"python"},
		"artifacts": []any{obj{"os": "linux", "arch": "amd64", "kind": "file-set", "entry": entry, "files": list}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLock(data, ParseOptions{AllowInsecureLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(l, s.options())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestEmbeddedEntryParses(t *testing.T) {
	d := newR12Doc()
	d.setFiles(r12File("a.whl", "wheel"), r12File("b.whl", "wheel"))
	d.set["entry"] = "embedded:bandit"
	if _, err := d.parse(t); err != nil {
		t.Fatalf("embedded entry refused: %v", err)
	}
}

func TestEmbeddedEntryNameRejected(t *testing.T) {
	for _, entry := range []string{"embedded:", "embedded:Bad", "embedded:a/b", "embedded:a b", "embedded:..", "embedded:-x"} {
		r12Reject(t, "embedded entry", func(d *r12Doc) { d.set["entry"] = entry })
	}
}

func TestEmbeddedEntryNeedsNoPlainFile(t *testing.T) {
	// The ordinary rules still hold for a dest entry.
	r12Reject(t, "not the dest of any file", func(d *r12Doc) { d.set["entry"] = "nope.py" })
}

func TestEmbeddedEntryProvisioned(t *testing.T) {
	registerTestEntry(t, "eng", "entry.py", []byte(embeddedBody))
	s := newR13Server(t)
	m := embeddedManager(t, s, "embedded:eng")
	p, err := m.Provision(context.Background(), "eng")
	if err != nil {
		t.Fatal(err)
	}
	// Name and digest only: nothing is written beside the install.
	if p.Entry != "" || p.EntryName != "eng" || p.EntrySHA256 != digestOf([]byte(embeddedBody)) {
		t.Errorf("Entry %q EntryName %q EntrySHA256 %q", p.Entry, p.EntryName, p.EntrySHA256)
	}
	names, err := os.ReadDir(filepath.Dir(p.Dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if strings.HasPrefix(n.Name(), ".gatelo-entry") {
			t.Errorf("stray entry file %s beside the install", n.Name())
		}
	}
	file, content, ok := EmbeddedEntry("eng")
	if !ok || file != "entry.py" || string(content) != embeddedBody {
		t.Errorf("EmbeddedEntry = %q %q %v", file, content, ok)
	}
	content[0] = 'X' // a copy: the registry is not changed
	if _, again, _ := EmbeddedEntry("eng"); string(again) != embeddedBody {
		t.Error("EmbeddedEntry returned the registry's own slice")
	}
	if err := verifySetTree(p.Dir, setKey(&m.lock.Engines[0].Artifacts[0]), setAnchor(&m.lock.Engines[0].Artifacts[0])); err != nil {
		t.Errorf("install: %v", err)
	}
}

func TestEmbeddedEntrySetKeyUnchanged(t *testing.T) {
	keyOf := func(entry string) string {
		d := newR12Doc() // boot.py (none) + a wheel
		d.set["entry"] = entry
		l, err := d.parse(t)
		if err != nil {
			t.Fatal(err)
		}
		return setKey(&l.Engines[0].Artifacts[0])
	}
	if keyOf("boot.py") != keyOf("embedded:bandit") {
		t.Fatal("set key depends on the entry")
	}
}

func TestEmbeddedEntryUnregisteredFails(t *testing.T) {
	s := newR13Server(t)
	m := embeddedManager(t, s, "embedded:eng")
	_, err := m.Provision(context.Background(), "eng")
	if err == nil || !strings.Contains(err.Error(), `embedded entry "eng" is not registered`) {
		t.Fatalf("got %v", err)
	}
}

func TestRegisterEmbeddedEntryRules(t *testing.T) {
	if err := registerEmbeddedEntry("Bad Name", "e.py", []byte("x")); err == nil {
		t.Error("bad name accepted")
	}
	if err := registerEmbeddedEntry("ok", "dir/e.py", []byte("x")); err == nil {
		t.Error("path as file name accepted")
	}
	if err := registerEmbeddedEntry("ok", "e.py", nil); err == nil {
		t.Error("empty body accepted")
	}
	registerTestEntry(t, "dup", "e.py", []byte("x"))
	if err := registerEmbeddedEntry("dup", "e.py", []byte("y")); err == nil {
		t.Error("duplicate accepted")
	}
}
