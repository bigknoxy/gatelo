package eslint

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/sarif"
)

// inputFile is what the entry gets on standard input.
type inputFile struct {
	Files []struct {
		Path string `json:"path"`
		Text string `json:"text"`
	} `json:"files"`
}

func readInput(t *testing.T, dir string) inputFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, (Adapter{}).StdinFile()))
	if err != nil {
		t.Fatal(err)
	}
	var in inputFile
	if err := json.Unmarshal(data, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

var _ runner.StdinProvider = Adapter{}
var _ runner.RawPathReporter = Adapter{}

func TestPrepareStagesFileBytesForStdin(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.js": "var a = 1;\n", "src/b.ts": "export const b = 2;\n", "x\u00e9.js": "\ufeffvar c;\n"})
	dir := prepared(t, root)
	in := readInput(t, dir)
	got := map[string]string{}
	for _, f := range in.Files {
		got[f.Path] = f.Text
	}
	want := map[string]string{"a.js": "var a = 1;\n", "src/b.ts": "export const b = 2;\n", "x\u00e9.js": "\ufeffvar c;\n"}
	if len(got) != len(want) {
		t.Fatalf("files = %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("text of %q = %q, want %q", k, got[k], v)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, (Adapter{}).StdinFile())); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0) {
		t.Fatalf("the input file must be private: %v %v", fi, err)
	}
}

// A file named a%20b.js is a different file from a b.js; its findings must
// reach the right one.
func TestRawPathsKeepPercentEscapesLiteral(t *testing.T) {
	if !(Adapter{}).RawPaths() {
		t.Fatal("RawPaths must be true")
	}
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a%20b.js": "eval('1');\n", "a b.js": "var x;\n"})
	raw := report(root, map[string]string{
		"a%20b.js": `[{"ruleId":"no-eval","severity":2,"message":"m","line":1,"column":1,"fatal":false}]`,
		"a b.js":   "",
	})
	var inv inventory
	inv, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	analysed := map[string]bool{}
	for _, a := range inv.Analysed {
		analysed[a] = true
	}
	out, err := Convert([]byte(raw), root, analysed)
	if err != nil {
		t.Fatal(err)
	}
	res, err := sarif.Parse(strings.NewReader(string(out)), sarif.Options{Root: root, RawPaths: true, LocalPaths: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Location.Path != "a%20b.js" {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestValidatorRequiresExplicitArrays(t *testing.T) {
	for name, edit := range map[string]func(string) string{
		"missing messages":   func(d string) string { return strings.Replace(d, `"messages":[],`, "", 1) },
		"null messages":      func(d string) string { return strings.Replace(d, `"messages":[]`, `"messages":null`, 1) },
		"object messages":    func(d string) string { return strings.Replace(d, `"messages":[]`, `"messages":{}`, 1) },
		"missing suppressed": func(d string) string { return strings.Replace(d, `"suppressedMessages":[],`, "", 1) },
		"null suppressed": func(d string) string {
			return strings.Replace(d, `"suppressedMessages":[]`, `"suppressedMessages":null`, 1)
		},
		"object suppressed": func(d string) string {
			return strings.Replace(d, `"suppressedMessages":[]`, `"suppressedMessages":{}`, 1)
		},
		"duplicate messages": func(d string) string { return strings.Replace(d, `"messages":[],`, `"messages":[],"messages":[],`, 1) },
		"duplicate suppress": func(d string) string {
			return strings.Replace(d, `"suppressedMessages":[],`, `"suppressedMessages":[],"suppressedMessages":[],`, 1)
		},
		"duplicate filePath": func(d string) string { return strings.Replace(d, `{"filePath":`, `{"filePath":"x","filePath":`, 1) },
		"escaped duplicate":  func(d string) string { return strings.Replace(d, `"messages":[],`, `"messages":[],"messages":[],`, 1) },
		"duplicate in nested": func(d string) string {
			return strings.Replace(d, `"messages":[]`, `"messages":[{"ruleId":"a","ruleId":"b","severity":1,"message":"m","line":1,"column":1}]`, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateWith(t, func(root string) string { return edit(okReport(root)) }); err == nil {
				t.Fatal("must fail")
			}
		})
	}
}

func TestConvertRequiresExplicitArrays(t *testing.T) {
	const f = `"filePath":"/root/a.js"`
	for name, doc := range map[string]string{
		"missing messages":   `[{` + f + `,"suppressedMessages":[]}]`,
		"null messages":      `[{` + f + `,"messages":null,"suppressedMessages":[]}]`,
		"missing suppressed": `[{` + f + `,"messages":[]}]`,
		"null suppressed":    `[{` + f + `,"messages":[],"suppressedMessages":null}]`,
		"duplicate key":      `[{` + f + `,"messages":[],"messages":[],"suppressedMessages":[]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Convert([]byte(doc), "/root", map[string]bool{"a.js": true}); err == nil {
				t.Fatal("must fail")
			}
		})
	}
	if _, err := Convert([]byte(`[{`+f+`,"messages":[],"suppressedMessages":[]}]`), "/root", map[string]bool{"a.js": true}); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareWarnsAboutSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	root := t.TempDir()
	outside := t.TempDir()
	writeFiles(t, root, map[string]string{"a.js": "x\n"})
	writeFiles(t, outside, map[string]string{"secret.js": "SECRET\n", "lib/z.js": "SECRET\n"})
	for link, target := range map[string]string{
		"leaf.js":   filepath.Join(outside, "secret.js"),
		"inner.ts":  "a.js",
		"vendored":  filepath.Join(outside, "lib"), // a directory link with no extension
		"notes.txt": "a.js",                        // not a source name: not reported
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Skip(err)
		}
	}
	dir := t.TempDir()
	warnings, err := (Adapter{}).Prepare(root, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %q, want one", warnings)
	}
	w := warnings[0]
	for _, name := range []string{"leaf.js", "inner.ts", "vendored"} {
		if !strings.Contains(w, name) {
			t.Errorf("warning %q does not name %s", w, name)
		}
	}
	if strings.Contains(w, "notes.txt") || !strings.Contains(w, "3") {
		t.Errorf("warning %q must count exactly the 3 links", w)
	}
	for _, f := range readInput(t, dir).Files {
		if strings.Contains(f.Text, "SECRET") || f.Path != "a.js" {
			t.Fatalf("a linked file was staged: %+v", f)
		}
	}
}

func TestPrepareNoWarningWithoutSymlinks(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, twoFiles)
	warnings, err := (Adapter{}).Prepare(root, t.TempDir())
	if err != nil || len(warnings) != 0 {
		t.Fatalf("warnings = %q, err = %v", warnings, err)
	}
}

func TestDirectorySymlinkAloneDoesNotMakeAdapterApply(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "d")); err != nil {
		t.Skip(err)
	}
	if ok, _, err := (Adapter{}).Applies(root); err != nil || ok {
		t.Fatalf("Applies = %v, %v", ok, err)
	}
}

func TestPrepareSkipsFilesOverTheSizeCap(t *testing.T) {
	old := maxFileBytes
	maxFileBytes = 10
	t.Cleanup(func() { maxFileBytes = old })
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"small.js": "x;\n", "big.js": strings.Repeat("x", 11)})
	dir := t.TempDir()
	if _, err := (Adapter{}).Prepare(root, dir); err != nil {
		t.Fatal(err)
	}
	cov, err := (Adapter{}).Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cov.Analysed, []string{"small.js"}) || len(cov.Skipped) != 1 || cov.Skipped[0] != (runner.SkippedFile{Path: "big.js", Reason: reasonTooLarge}) {
		t.Fatalf("coverage = %+v", cov)
	}
	if in := readInput(t, dir); len(in.Files) != 1 || in.Files[0].Path != "small.js" {
		t.Fatalf("input = %+v", in)
	}
}

func TestPrepareFailsOverTheTotalCap(t *testing.T) {
	old := maxTotalBytes
	maxTotalBytes = 10
	t.Cleanup(func() { maxTotalBytes = old })
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.js": strings.Repeat("x", 6), "b.js": strings.Repeat("y", 6)})
	if _, err := (Adapter{}).Prepare(root, t.TempDir()); err == nil {
		t.Fatal("a tree over the total cap must fail the run")
	}
}

// A symlink that replaces an analysed file after the scan is never read.
func TestPrepareDoesNotFollowALinkSwappedInAfterTheScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.js")
	if err := os.WriteFile(outside, []byte("SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, root, map[string]string{"a.js": "x\n"})
	afterScan = func() {
		_ = os.Remove(filepath.Join(root, "a.js"))
		_ = os.Symlink(outside, filepath.Join(root, "a.js"))
	}
	t.Cleanup(func() { afterScan = nil })
	dir := t.TempDir()
	if _, err := (Adapter{}).Prepare(root, dir); err == nil {
		t.Fatal("a swapped-in link must fail the run")
	}
	if data, err := os.ReadFile(filepath.Join(dir, (Adapter{}).StdinFile())); err == nil && strings.Contains(string(data), "SECRET") {
		t.Fatal("outside bytes were staged")
	}
}

var _ = errors.New
