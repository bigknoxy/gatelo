package golang

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func goRootWith(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, map[string]string{"VERSION": version})
	return dir
}

func TestCheckModule(t *testing.T) {
	const mod = "module m\n\ngo 1.27\n"
	cases := []struct {
		name    string
		files   map[string]string
		version string
		want    []string // substrings of the error; nil = ok
	}{
		{"ok", map[string]string{"go.mod": mod}, "go1.27.5\ntime 2026\n", nil},
		{"no go.mod", map[string]string{"a.go": ""}, "go1.27.5\n", []string{"no go.mod at tree root"}},
		{"go.work", map[string]string{"go.mod": mod, "go.work": "go 1.27\n"}, "go1.27.5\n", []string{"go.work"}},
		{"go.work.sum", map[string]string{"go.mod": mod, "go.work.sum": ""}, "go1.27.5\n", []string{"go.work"}},
		{"nested", map[string]string{"go.mod": mod, "tools/go.mod": mod, "a/b/go.mod": mod}, "go1.27.5\n", []string{"a/b/go.mod", "tools/go.mod"}},
		{"nested allowed", map[string]string{"go.mod": mod, "vendor/x/go.mod": mod, "testdata/go.mod": mod,
			"_examples/go.mod": mod, ".hidden/go.mod": mod, "a/testdata/b/go.mod": mod}, "go1.27.5\n", nil},
		{"directive newer", map[string]string{"go.mod": "module m\n\ngo 1.99\n"}, "go1.27.5\n",
			[]string{"module requires go 1.99, gatelo pins go 1.27.5"}},
		{"directive newer patch", map[string]string{"go.mod": "module m\n\ngo 1.27.6\n"}, "go1.27.5\n",
			[]string{"module requires go 1.27.6, gatelo pins go 1.27.5"}},
		{"directive equal", map[string]string{"go.mod": "module m\n\ngo 1.27.5\n"}, "go1.27.5\n", nil},
		{"directive older", map[string]string{"go.mod": "module m\n\ngo 1.21\n"}, "go1.27.5\n", nil},
		{"directive language only equal minor", map[string]string{"go.mod": "module m\n\ngo 1.27\n"}, "go1.27.0\n", nil},
		{"directive with comment", map[string]string{"go.mod": "module m\n\ngo 1.27.5 // pinned\n"}, "go1.27.5\n", nil},
		{"directive absent", map[string]string{"go.mod": "module m\n"}, "go1.27.5\n", nil},
		{"version crlf", map[string]string{"go.mod": mod}, "go1.27.5\r\n", nil},
		{"bad version file", map[string]string{"go.mod": mod}, "banana\n", []string{"VERSION"}},
		{"empty version file", map[string]string{"go.mod": mod}, "", []string{"VERSION"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.files)
			err := CheckModule(root, goRootWith(t, c.version))
			if c.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

func TestCheckModuleNestedListCapped(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"go.mod": "module m\n\ngo 1.27\n"}
	for i := 0; i < 15; i++ {
		files[filepath.ToSlash(filepath.Join("m"+string(rune('a'+i)), "go.mod"))] = "module x\n"
	}
	write(t, root, files)
	err := CheckModule(root, goRootWith(t, "go1.27.5\n"))
	if err == nil {
		t.Fatal("accepted")
	}
	if n := strings.Count(err.Error(), "/go.mod"); n != 10 {
		t.Fatalf("%d paths named: %v", n, err)
	}
}

func TestCheckModuleMissingVersionFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.27\n"})
	if err := CheckModule(root, t.TempDir()); err == nil {
		t.Fatal("accepted")
	}
}

func TestCheckModuleSymlinkedGoMod(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	write(t, outside, map[string]string{"go.mod": "module m\n\ngo 1.27\n"})
	root := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "go.mod"), filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if err := CheckModule(root, goRootWith(t, "go1.27.5\n")); err == nil {
		t.Fatal("accepted")
	}
}

func TestCheckModuleGoModDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "go.mod"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckModule(root, goRootWith(t, "go1.27.5\n")); err == nil {
		t.Fatal("accepted")
	}
}
