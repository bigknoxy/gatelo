package golang

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gatelo/internal/scanner/runner"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func sorted(inv Inventory) ([]string, []runner.SkippedFile) {
	a := slices.Clone(inv.Analysed)
	s := slices.Clone(inv.Skipped)
	slices.Sort(a)
	slices.SortFunc(s, func(x, y runner.SkippedFile) int { return strings.Compare(x.Path, y.Path) })
	return a, s
}

func TestScan(t *testing.T) {
	const pkg = "package a\n"
	otherOS := "a_windows.go"
	if runtime.GOOS == "windows" {
		otherOS = "a_linux.go"
	}
	cases := []struct {
		name     string
		files    map[string]string
		analysed []string
		skipped  []runner.SkippedFile
	}{
		{"empty", nil, nil, nil},
		{"plain", map[string]string{"a.go": pkg, "d/b.go": pkg}, []string{"a.go", "d/b.go"}, nil},
		{"test file analysed", map[string]string{"a.go": pkg, "a_test.go": pkg}, []string{"a.go", "a_test.go"}, nil},
		{"non go ignored", map[string]string{"README.md": "x", "go.mod": "module m\n"}, nil, nil},
		{"vendor excluded", map[string]string{"a.go": pkg, "vendor/x/y.go": pkg, "vendor/modules.txt": "", "sub/vendor/z.go": pkg},
			[]string{"a.go"}, []runner.SkippedFile{}},
		{"upper extension", map[string]string{"A.GO": pkg, "b.Go": pkg},
			nil, []runner.SkippedFile{{Path: "A.GO", Reason: "extension"}, {Path: "b.Go", Reason: "extension"}}},
		{"cgo", map[string]string{"c.go": "package a\n\nimport \"C\"\n"},
			nil, []runner.SkippedFile{{Path: "c.go", Reason: "cgo"}}},
		{"cgo grouped import", map[string]string{"c.go": "package a\n\nimport (\n\t\"fmt\"\n\t\"C\"\n)\n\nvar _ = fmt.Sprint\n"},
			nil, []runner.SkippedFile{{Path: "c.go", Reason: "cgo"}}},
		{"constraint ignore", map[string]string{"i.go": "//go:build ignore\n\npackage a\n"},
			nil, []runner.SkippedFile{{Path: "i.go", Reason: "build-constraints"}}},
		{"constraint filename", map[string]string{otherOS: pkg, "ok.go": pkg},
			[]string{"ok.go"}, []runner.SkippedFile{{Path: otherOS, Reason: "build-constraints"}}},
		{"go ignored dirs", map[string]string{"testdata/x.go": pkg, "_x/y.go": pkg, ".x/z.go": pkg, "a/testdata/q/w.go": pkg, "ok.go": pkg},
			[]string{"ok.go"}, []runner.SkippedFile{
				{Path: ".x/z.go", Reason: "go-ignored-dir"}, {Path: "_x/y.go", Reason: "go-ignored-dir"},
				{Path: "a/testdata/q/w.go", Reason: "go-ignored-dir"}, {Path: "testdata/x.go", Reason: "go-ignored-dir"},
			}},
		{"ignored dir wins over constraints", map[string]string{"testdata/i.go": "//go:build ignore\n\npackage a\n"},
			nil, []runner.SkippedFile{{Path: "testdata/i.go", Reason: "go-ignored-dir"}}},
		{"ignored dir inside vendor not counted", map[string]string{"vendor/testdata/x.go": pkg}, nil, []runner.SkippedFile{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.files)
			inv, err := Scan(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			a, s := sorted(inv)
			if !slices.Equal(a, c.analysed) {
				t.Errorf("analysed %v, want %v", a, c.analysed)
			}
			if !slices.Equal(s, c.skipped) && !(len(s) == 0 && len(c.skipped) == 0) {
				t.Errorf("skipped %v, want %v", s, c.skipped)
			}
		})
	}
}

func TestScanSymlinkedFileFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	write(t, outside, map[string]string{"x.go": "package a\n"})
	root := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "x.go"), filepath.Join(root, "evil.go")); err != nil {
		t.Fatal(err)
	}
	_, err := Scan(root, nil)
	if err == nil || !strings.Contains(err.Error(), "evil.go") {
		t.Fatalf("err=%v", err)
	}
}

func TestScanSymlinkedDirFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	write(t, outside, map[string]string{"x.go": "package a\n"})
	for _, rel := range []string{"lnk", "sub/lnk", "testdata/lnk", ".hidden/lnk"} {
		t.Run(rel, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{"a.go": "package a\n", "sub/b.go": "package b\n", "testdata/t.go": "package t\n", ".hidden/h.go": "package h\n"})
			if err := os.Symlink(outside, filepath.Join(root, filepath.FromSlash(rel))); err != nil {
				t.Fatal(err)
			}
			_, err := Scan(root, nil)
			if err == nil || err.Error() != "symlinked directory unsupported: "+rel {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestScanSymlinkedEngineInputsFail(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	write(t, outside, map[string]string{"f": "x\n"})
	for _, name := range []string{"go.mod", "go.sum", "staticcheck.conf", "sub/go.sum", "z.GO", "b.Go", "sub/c.gO", "GO.SUM"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{"a.go": "package a\n", "sub/b.go": "package b\n"})
			if err := os.Symlink(filepath.Join(outside, "f"), filepath.Join(root, filepath.FromSlash(name))); err != nil {
				t.Fatal(err)
			}
			_, err := Scan(root, nil)
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestScanSymlinkedOtherFileAllowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	write(t, outside, map[string]string{"f": "x\n"})
	root := t.TempDir()
	write(t, root, map[string]string{"a.go": "package a\n"})
	if err := os.Symlink(filepath.Join(outside, "f"), filepath.Join(root, "README.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "missing"), filepath.Join(root, "dangling")); err != nil {
		t.Fatal(err)
	}
	inv, err := Scan(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(inv.Analysed, []string{"a.go"}) || len(inv.Skipped) != 0 {
		t.Fatalf("%+v", inv)
	}
}

func TestScanSymlinkInVendorIgnored(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	root := t.TempDir()
	write(t, root, map[string]string{"vendor/x.txt": ""})
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "vendor", "evil.go")); err != nil {
		t.Fatal(err)
	}
	inv, err := Scan(root, nil)
	if err == nil || err.Error() != "symlink in vendor unsupported: vendor/evil.go" {
		t.Fatalf("inventory=%+v err=%v", inv, err)
	}
}

func TestScanSymlinkDirInVendor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	root := t.TempDir()
	write(t, root, map[string]string{"vendor/x.txt": ""})
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "vendor", "linked")); err != nil {
		t.Fatal(err)
	}
	_, err := Scan(root, nil)
	if err == nil || err.Error() != "symlink in vendor unsupported: vendor/linked" {
		t.Fatalf("err=%v", err)
	}
}

func TestApplies(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"empty", nil, false},
		{"other files", map[string]string{"a.py": "", "go.mod": "module m\n", "README": "x"}, false},
		{"go", map[string]string{"d/a.go": ""}, true},
		{"test only", map[string]string{"a_test.go": ""}, true},
		{"upper case", map[string]string{"A.GO": ""}, true},
		{"mixed case", map[string]string{"a.Go": ""}, true},
		{"hidden directory", map[string]string{".x/a.go": ""}, true},
		{"testdata", map[string]string{"testdata/a.go": ""}, true},
		{"vendor", map[string]string{"vendor/a.go": ""}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.files)
			ok, reason, err := Applies(root)
			if err != nil || ok != c.want || (!ok && reason == "") {
				t.Fatalf("ok=%v reason=%q err=%v", ok, reason, err)
			}
		})
	}
}

func TestAppliesIgnoresSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	outside := t.TempDir()
	write(t, outside, map[string]string{"a.go": ""})
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "a.go"), filepath.Join(root, "b.go")); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := Applies(root); ok || err != nil {
		t.Fatal(ok, err)
	}
}
