package engines

import (
	"archive/tar"
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestManifestContents(t *testing.T) {
	b := mkTar(t, []tent{{name: "bin/", typ: tar.TypeDir}, {name: "bin/tool", body: "abc"}, {name: "l", typ: tar.TypeSymlink, link: "bin/tool"}})
	f := newFixture(t, b)
	m := f.manager(t, "tar.gz", "bin/tool", sum(b), int64(len(b)), nil)
	if _, err := m.Ensure(context.Background(), "eng"); err != nil {
		t.Fatal(err)
	}
	mf, err := readManifest(extractDirOf(f, b))
	if err != nil {
		t.Fatal(err)
	}
	if mf.Archive != sum(b) || mf.Executable != "bin/tool" {
		t.Errorf("bad header: %+v", mf)
	}
	byPath := map[string]manifestEntry{}
	for _, e := range mf.Entries {
		byPath[e.Path] = e
	}
	if e := byPath["bin/tool"]; e.Type != "file" || e.Size != 3 || e.SHA256 != sum([]byte("abc")) || e.Mode != uint32(wantPerm(0o755)) {
		t.Errorf("bin/tool: %+v", e)
	}
	if e := byPath["l"]; e.Type != "symlink" || e.Target != filepath.FromSlash("bin/tool") { // as os.Readlink reports it
		t.Errorf("l: %+v", e)
	}
	if e := byPath["bin"]; e.Type != "dir" {
		t.Errorf("bin: %+v", e)
	}
	// Reserved name cannot be smuggled in by an archive.
	evil := mkTar(t, []tent{{name: manifestName, body: "{}"}, {name: "bin/tool", body: "x"}})
	if _, _, err := ensureArchive(t, "tar.gz", evil, "bin/tool"); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("archive supplying manifest name: %v", err)
	}
}
