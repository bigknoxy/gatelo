package golang

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func goRootWith(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, map[string]string{"VERSION": version})
	return dir
}

// checkModule runs both halves, as the adapters do across Prepare and Env.
func checkModule(root, goRoot string) error {
	directive, _, err := CheckLayout(root, nil)
	if err != nil {
		return err
	}
	return CheckToolchain(directive, goRoot)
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
			err := checkModule(root, goRootWith(t, c.version))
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

func TestCheckLayoutLocalReplace(t *testing.T) {
	cases := []struct {
		name    string
		replace string
		want    string
	}{
		{"single line", "replace example.com/old => ../x", "../x"},
		{"block", "replace (\n\texample.com/old => ./x\n)", "./x"},
		{"absolute", "replace example.com/old => /abs", "/abs"},
		{"quoted", "replace example.com/old => \"../x\"", "../x"},
		{"quoted with space", "replace example.com/old => \"../external module\"", "../external module"},
		{"quoted with slashes", "replace example.com/old => \"../a//b\"", "../a//b"},
		{"quoted with escape", "replace example.com/old => \"..\\x20y\"", ".. y"},
		{"raw string", "replace example.com/old => `../raw dir`", "../raw dir"},
		{"raw string with slashes", "replace example.com/old => `../a//b c`", "../a//b c"},
		{"block quoted with space", "replace (\n\texample.com/old => \"../a b\"\n)", "../a b"},
		{"block raw", "replace (\n\texample.com/old => `../a b`\n)", "../a b"},
		{"trailing comment", "replace example.com/old => ../x // note", "../x"},
		{"quoted versioned allowed", "replace example.com/old => \"example.com/new\" v1.2.3", ""},
		{"comment marker inside quoted module path", "replace \"example.com//old\" => example.com/new v1.2.3", ""},
		{"windows relative", "replace example.com/old => .\\x", ".\\x"},
		{"dotdot", "replace example.com/old => ..", ".."},
		{"block no space", "replace(\n\texample.com/old => ../x\n)", "../x"},
		{"versioned old allowed only with versioned new", "replace example.com/old v1.0.0 => ../x", "../x"},
		{"versioned allowed", "replace example.com/old => example.com/new v1.2.3", ""},
		{"comment allowed", "// replace example.com/old => ../x", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{"go.mod": "module m\n\n" + c.replace + "\n"})
			_, _, err := CheckLayout(root, nil)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			want := "go.mod replace to a local path unsupported: " + c.want
			if err == nil || err.Error() != want {
				t.Fatalf("err=%v, want %q", err, want)
			}
		})
	}
}

func TestCheckLayoutVendorLocalReplace(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"go.mod":             "module m\n",
		"vendor/modules.txt": "# example.com/old v1.0.0 => ../local\n# example.com/old => ../local\n",
	})
	_, _, err := CheckLayout(root, nil)
	want := "go.mod replace to a local path unsupported: ../local"
	if err == nil || err.Error() != want {
		t.Fatalf("err=%v, want %q", err, want)
	}
}

func TestCheckModuleNestedListCapped(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"go.mod": "module m\n\ngo 1.27\n"}
	for i := 0; i < 15; i++ {
		files[filepath.ToSlash(filepath.Join("m"+string(rune('a'+i)), "go.mod"))] = "module x\n"
	}
	write(t, root, files)
	err := checkModule(root, goRootWith(t, "go1.27.5\n"))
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
	if err := checkModule(root, t.TempDir()); err == nil {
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
	if err := checkModule(root, goRootWith(t, "go1.27.5\n")); err == nil {
		t.Fatal("accepted")
	}
}

func TestCheckModuleGoModDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "go.mod"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkModule(root, goRootWith(t, "go1.27.5\n")); err == nil {
		t.Fatal("accepted")
	}
}

func TestCheckLayoutVendorLocalReplaceQuoted(t *testing.T) {
	for name, line := range map[string]string{
		"quoted space": "# example.com/old v1.0.0 => \"../a b\"",
		"raw":          "# example.com/old => `../a b`",
		"slashes":      "# example.com/old => \"../a//b\"",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{"go.mod": "module m\n", "vendor/modules.txt": line + "\n"})
			_, _, err := CheckLayout(root, nil)
			if err == nil || !strings.HasPrefix(err.Error(), "go.mod replace to a local path unsupported: ../a") {
				t.Fatalf("err=%v", err)
			}
		})
	}
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n",
		"vendor/modules.txt": "# example.com/old v1.0.0 => example.com/new v1.2.3\n"})
	if _, _, err := CheckLayout(root, nil); err != nil {
		t.Fatal(err)
	}
}

func TestCheckLayoutMalformedReplace(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\nreplace a => \"../x\n"})
	if _, _, err := CheckLayout(root, nil); err == nil {
		t.Fatal("unterminated string accepted")
	}
}

func TestPrepareVendorSymlinkBeforeRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	t.Setenv("GATELO_GOMODCACHE", "")
	t.Run("symlinked vendor dir", func(t *testing.T) {
		outside := t.TempDir()
		write(t, outside, map[string]string{"modules.txt": "# a v1 => ../local\n"})
		root := t.TempDir()
		write(t, root, map[string]string{"go.mod": modFile, "a.go": "package m\n"})
		if err := os.Symlink(outside, filepath.Join(root, "vendor")); err != nil {
			t.Fatal(err)
		}
		err := Prepare(root, t.TempDir(), nil)
		if err == nil || !strings.Contains(err.Error(), "symlink in vendor unsupported: vendor") ||
			strings.Contains(err.Error(), "local path") {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("symlinked modules.txt", func(t *testing.T) {
		outside := t.TempDir()
		write(t, outside, map[string]string{"m.txt": "# a v1 => ../local\n"})
		root := t.TempDir()
		write(t, root, map[string]string{"go.mod": modFile, "a.go": "package m\n", "vendor/x/x.go": "package x\n"})
		if err := os.Symlink(filepath.Join(outside, "m.txt"), filepath.Join(root, "vendor", "modules.txt")); err != nil {
			t.Fatal(err)
		}
		err := Prepare(root, t.TempDir(), nil)
		if err == nil || !strings.Contains(err.Error(), "symlink in vendor unsupported: vendor/modules.txt") ||
			strings.Contains(err.Error(), "local path") {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("modules.txt is a directory", func(t *testing.T) {
		root := t.TempDir()
		write(t, root, map[string]string{"go.mod": modFile, "a.go": "package m\n", "vendor/modules.txt/x": "x"})
		err := Prepare(root, t.TempDir(), nil)
		if err == nil || !strings.Contains(err.Error(), "vendor/modules.txt is not a regular file") {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestCheckLayoutExcludedNested(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"go.mod":                  modFile,
		"a.go":                    "package m\n",
		"spikes/ts/go.mod":        "module x\n",
		"spikes/ts/x.go":          "package x\n",
		"spikes/ts/b_wasm/go.mod": "module y\n",
		"spikes/ts/b_wasm/y.go":   "package y\n",
		"other/go.mod":            "module z\n",
	})
	if _, _, err := CheckLayout(root, []string{"spikes/**"}); err == nil ||
		!strings.Contains(err.Error(), "other/go.mod") || strings.Contains(err.Error(), "spikes") {
		t.Fatalf("partial exclude: err=%v", err)
	}
	_, skip, err := CheckLayout(root, []string{"spikes/**", "other"})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if strings.Join(skip, ",") != "other,spikes/ts/b_wasm,spikes/ts" {
		t.Fatalf("skip=%v", skip)
	}
	inv, err := Scan(root, skip)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(inv.Analysed, ",") != "a.go" || len(inv.Skipped) != 2 {
		t.Fatalf("inv=%+v", inv)
	}
	for _, s := range inv.Skipped {
		if s.Reason != reasonExcludedMod {
			t.Fatalf("skipped=%+v", s)
		}
	}
	if underAny([]string{"spikes/ts"}, "spikes/tsx/a.go") {
		t.Fatal("prefix must stop at a segment boundary")
	}
}

func TestCheckLayoutModuleInsideExcludedModule(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"go.mod", "spikes/ts/go.mod", "spikes/ts/sub/go.mod"} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("module m\n\ngo 1.22\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, skip, err := CheckLayout(root, []string{"spikes/ts"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(skip, "spikes/ts") || !slices.Contains(skip, "spikes/ts/sub") {
		t.Fatalf("skip = %v", skip)
	}
}
