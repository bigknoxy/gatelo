package eslint

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gatelo/internal/scanner/engines"
	"gatelo/internal/scanner/runner"
)

// writeFiles creates each relative path under root with the given content.
func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// prepared runs Prepare on root and returns the private directory it wrote to.
func prepared(t *testing.T, root string) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := (Adapter{}).Prepare(root, dir); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	return dir
}

// report builds an ESLint JSON report with one result per named file, each
// with the given messages JSON (an array) and no suppressed messages.
func report(root string, msgs map[string]string) string {
	var parts []string
	for rel, m := range msgs {
		if m == "" {
			m = "[]"
		}
		p, _ := json.Marshal(filepath.Join(root, filepath.FromSlash(rel)))
		parts = append(parts, `{"filePath":`+string(p)+`,"messages":`+m+`,"suppressedMessages":[],"errorCount":0,"warningCount":0}`)
	}
	slices.Sort(parts)
	return "[" + strings.Join(parts, ",") + "]"
}

var twoFiles = map[string]string{"a.js": "var x = 1;\n", "pkg/c.ts": "export const y: number = 2;\n"}

func validateWith(t *testing.T, doc func(root string) string) error {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, twoFiles)
	dir := prepared(t, root)
	if err := os.WriteFile(filepath.Join(dir, "result.sarif"), []byte(doc(root)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := (Adapter{}).Validate(runner.Validation{Root: root, Dir: dir})
	return err
}

func okReport(root string) string { return report(root, map[string]string{"a.js": "", "pkg/c.ts": ""}) }

func TestValidatorAcceptsCompleteScan(t *testing.T) {
	if err := validateWith(t, okReport); err != nil {
		t.Fatalf("complete scan rejected: %v", err)
	}
	// Findings are not failures.
	err := validateWith(t, func(root string) string {
		return report(root, map[string]string{"a.js": `[{"ruleId":"no-eval","severity":2,"message":"m","line":1,"column":1}]`, "pkg/c.ts": ""})
	})
	if err != nil {
		t.Fatalf("a finding rejected: %v", err)
	}
}

func TestValidatorMissingFile(t *testing.T) {
	err := validateWith(t, func(root string) string { return report(root, map[string]string{"a.js": ""}) })
	if err == nil || !strings.Contains(err.Error(), "pkg/c.ts") {
		t.Fatalf("a file with no result must fail and be named: %v", err)
	}
}

func TestValidatorExtraFile(t *testing.T) {
	err := validateWith(t, func(root string) string {
		return report(root, map[string]string{"a.js": "", "pkg/c.ts": "", "other.js": ""})
	})
	if err == nil || !strings.Contains(err.Error(), "other.js") {
		t.Fatalf("a result for a file that is not analysed must fail and be named: %v", err)
	}
}

func TestValidatorDuplicateResult(t *testing.T) {
	err := validateWith(t, func(root string) string {
		a := report(root, map[string]string{"a.js": ""})
		return strings.TrimSuffix(report(root, map[string]string{"a.js": "", "pkg/c.ts": ""}), "]") + "," + strings.Trim(a, "[]") + "]"
	})
	if err == nil {
		t.Fatal("two results for one file must fail")
	}
}

func TestValidatorFatalParse(t *testing.T) {
	err := validateWith(t, func(root string) string {
		return report(root, map[string]string{"a.js": `[{"ruleId":null,"fatal":true,"severity":2,"message":"Parsing error: x","line":1,"column":1}]`, "pkg/c.ts": ""})
	})
	if err == nil || !strings.Contains(err.Error(), "a.js") {
		t.Fatalf("a parse error must fail the run and name the file: %v", err)
	}
}

func TestValidatorSuppressedMessagesNonEmpty(t *testing.T) {
	err := validateWith(t, func(root string) string {
		doc := okReport(root)
		return strings.Replace(doc, `"suppressedMessages":[]`, `"suppressedMessages":[{"ruleId":"no-eval","severity":2,"message":"m","suppressions":[{"kind":"directive","justification":""}]}]`, 1)
	})
	if err == nil || !strings.Contains(err.Error(), "suppress") {
		t.Fatalf("suppressed messages must fail the run: %v", err)
	}
}

func TestValidatorMissingSuppressedMessagesKey(t *testing.T) {
	err := validateWith(t, func(root string) string {
		return strings.ReplaceAll(okReport(root), `"suppressedMessages":[],`, "")
	})
	if err == nil {
		t.Fatal("a result without the suppressedMessages proof must fail")
	}
}

func TestValidatorNullRuleNonFatal(t *testing.T) {
	err := validateWith(t, func(root string) string {
		return report(root, map[string]string{"a.js": `[{"ruleId":null,"severity":1,"message":"File ignored because no matching configuration was supplied.","line":0,"column":0}]`, "pkg/c.ts": ""})
	})
	if err == nil || !strings.Contains(err.Error(), "a.js") {
		t.Fatalf("a message without a rule must fail the run and name the file: %v", err)
	}
}

func TestValidatorRejectsMalformedReport(t *testing.T) {
	for name, doc := range map[string]string{"not json": "x", "object": "{}", "empty": ""} {
		if err := validateWith(t, func(string) string { return doc }); err == nil {
			t.Errorf("%s: must fail", name)
		}
	}
}

func TestValidatorRelativeFilePaths(t *testing.T) {
	err := validateWith(t, func(string) string {
		return `[{"filePath":"a.js","messages":[],"suppressedMessages":[]},{"filePath":"pkg/c.ts","messages":[],"suppressedMessages":[]}]`
	})
	if err != nil {
		t.Fatalf("relative file paths rejected: %v", err)
	}
}

func TestValidatorRejectsPathOutsideRoot(t *testing.T) {
	sep := string(filepath.Separator)
	for name, outside := range map[string]func(root string) string{
		// Not filepath.Join, which would clean the ".." away.
		"absolute": func(root string) string { return root + sep + ".." + sep + "a.js" },
		"relative": func(string) string { return ".." + sep + "a.js" },
		"rooted":   func(string) string { return sep + "a.js" },
		"sibling":  func(root string) string { return root + "-x" + sep + "a.js" },
	} {
		err := validateWith(t, func(root string) string {
			p, err := json.Marshal(outside(root))
			if err != nil {
				t.Fatal(err)
			}
			return strings.TrimSuffix(okReport(root), "]") + `,{"filePath":` + string(p) + `,"messages":[],"suppressedMessages":[]}]`
		})
		if err == nil || !strings.Contains(err.Error(), "outside the tree") {
			t.Errorf("%s: a result outside the root must fail as outside the tree: %v", name, err)
		}
	}
}

func TestPrepareInventorySkipsWithReasons(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"a.js":                      "x\n",
		"b.cjs":                     "x\n",
		"c.mjs":                     "x\n",
		"d.jsx":                     "x\n",
		"e.ts":                      "x\n",
		"f.tsx":                     "x\n",
		"g.mts":                     "x\n",
		"h.cts":                     "x\n",
		"src/deep/i.js":             "x\n",
		"node_modules/dep/index.js": "x\n",
		"web/node_modules/p/q.ts":   "x\n",
		"dist/app.min.js":           "x\n",
		"dist/lib.min.mjs":          "x\n",
		"dist/lib.min.cjs":          "x\n",
		"types/index.d.ts":          "x\n",
		"types/index.d.mts":         "x\n",
		"types/index.d.cts":         "x\n",
		"UPPER.JS":                  "x\n",
		"dist/APP2.MIN.JS":          "x\n",
		"types/OTHER.D.TS":          "x\n",
		"notes.txt":                 "hello",
		"style.css":                 "a{}",
		".git/hooks/pre.js":         "x\n",
	})
	if err := os.Symlink("a.js", filepath.Join(root, "link.js")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	dir := t.TempDir()
	if _, err := (Adapter{}).Prepare(root, dir); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	cov, err := (Adapter{}).Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !cov.Known {
		t.Fatal("coverage must be known")
	}
	// Only .min.js and .d.ts are exempt, as the plan lists; the other minified
	// and declaration suffixes are ordinary files and are analysed.
	wantAnalysed := []string{"a.js", "b.cjs", "c.mjs", "d.jsx", "e.ts", "f.tsx", "g.mts", "h.cts", "src/deep/i.js",
		"dist/lib.min.mjs", "dist/lib.min.cjs", "types/index.d.mts", "types/index.d.cts", "UPPER.JS"}
	got := slices.Clone(cov.Analysed)
	slices.Sort(got)
	slices.Sort(wantAnalysed)
	if !slices.Equal(got, wantAnalysed) {
		t.Fatalf("analysed = %v, want %v", got, wantAnalysed)
	}
	want := map[string]string{
		"node_modules/dep/index.js": reasonVendored,
		"web/node_modules/p/q.ts":   reasonVendored,
		"dist/app.min.js":           reasonMinified,
		"types/index.d.ts":          reasonDeclaration,
		"dist/APP2.MIN.JS":          reasonMinified,
		"types/OTHER.D.TS":          reasonDeclaration,
	}
	gotSkipped := map[string]string{}
	for _, s := range cov.Skipped {
		gotSkipped[s.Path] = s.Reason
	}
	for p, reason := range want {
		if gotSkipped[p] != reason {
			t.Fatalf("skipped[%s] = %q, want %q (all: %v)", p, gotSkipped[p], reason, gotSkipped)
		}
	}
	if len(gotSkipped) != len(want) {
		t.Fatalf("unexpected skipped entries: %v", gotSkipped)
	}
	// A symlink is neither analysed nor a skipped file; the inventory keeps it.
	inv, err := readInventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(inv.Symlinks, []string{"link.js"}) {
		t.Fatalf("symlinks = %v, want [link.js]", inv.Symlinks)
	}
	if slices.ContainsFunc(cov.Skipped, func(s runner.SkippedFile) bool { return s.Reason == "symlink" }) {
		t.Fatalf("a symlink must not be reported as a skipped file: %+v", cov.Skipped)
	}
}

func TestApplies(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"js", map[string]string{"a.js": "x\n"}, true},
		{"ts", map[string]string{"a.ts": "x\n"}, true},
		{"tsx", map[string]string{"src/a.tsx": "x\n"}, true},
		{"only a declaration", map[string]string{"a.d.ts": "x\n"}, true},
		{"only vendored", map[string]string{"node_modules/a/i.js": "x\n"}, true},
		{"no js", map[string]string{"main.go": "package main\n", "README.md": "x", "data.json": "{}"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeFiles(t, root, c.files)
			ok, _, err := Adapter{}.Applies(root)
			if err != nil {
				t.Fatal(err)
			}
			if ok != c.want {
				t.Fatalf("Applies = %v, want %v", ok, c.want)
			}
		})
	}
}

func TestSymlinkOnlyTreeApplies(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("missing.js", filepath.Join(root, "only.js")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	ok, _, err := (Adapter{}).Applies(root)
	if err != nil || !ok {
		t.Fatalf("Applies for only symlink = %v, %v; want true", ok, err)
	}
}

func TestArgv(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, twoFiles)
	dir := prepared(t, root)
	out := filepath.Join(dir, "result.sarif")
	got := Adapter{}.Argv("/x/entry.cjs", root, out)
	want := []string{"/x/entry.cjs", root, out}
	if !slices.Equal(got, want) {
		t.Fatalf("argv = %v, want %v", got, want)
	}
}

func TestArgvWithoutInventoryIsRejectedSentinel(t *testing.T) {
	got := Adapter{}.Argv("/x/entry.cjs", "/repo", filepath.Join(t.TempDir(), "result.sarif"))
	if len(got) != 1 || got[0] != "" {
		t.Fatalf("argv without an inventory must be the empty-command sentinel: %v", got)
	}
}

func TestSucceededCodes(t *testing.T) {
	a := Adapter{}
	if !a.Succeeded(0) {
		t.Fatal("exit 0 must succeed")
	}
	// The entry exits 0 whatever it finds, so every other code is a failure.
	for _, code := range []int{1, 2, 3, -1, 127} {
		if a.Succeeded(code) {
			t.Fatalf("exit %d must fail", code)
		}
	}
}

func TestStderrCheckerFailsOnAnyOutput(t *testing.T) {
	a := Adapter{}
	for _, line := range []string{"gatelo eslint: boom", "Warning: x", "(node:1) ExperimentalWarning: y", " "} {
		if err := a.CheckStderrLine(line); err == nil {
			t.Errorf("%q must fail", line)
		}
	}
	err := a.CheckStderrLine("bad\u202E\uFE0F\u2028name")
	if err == nil || strings.ContainsAny(err.Error(), "\u202E\uFE0F\u2028") {
		t.Fatalf("hostile stderr was not sanitized: %v", err)
	}
	// Zero stderr bytes is the invariant, so a blank line fails too.
	if err := a.CheckStderrLine(""); err == nil {
		t.Fatal("an empty stderr line must fail")
	}
}

func TestHostileFilenameRemainsExactInCoverage(t *testing.T) {
	root := t.TempDir()
	hostile := "bad\u202E\uFE0F\u2028name.js"
	writeFiles(t, root, map[string]string{hostile: "x\n"})
	dir := prepared(t, root)
	cov, err := (Adapter{}).Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.Analysed) != 1 || cov.Analysed[0] != hostile {
		t.Fatalf("coverage path = %#v, want exact filename %q", cov.Analysed, hostile)
	}
}

func TestFilesystemErrorIsSanitizedAtAdapterBoundary(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing\u202Eroot")
	_, _, err := (Adapter{}).Applies(root)
	if err == nil || strings.Contains(err.Error(), "\u202E") {
		t.Fatalf("hostile filesystem error was not sanitized: %v", err)
	}
}

func TestAdapterIsOutputConverter(t *testing.T) {
	var _ runner.OutputConverter = Adapter{}
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.js": "x\n"})
	raw := []byte(report(root, map[string]string{"a.js": ""}))
	got, err := (Adapter{}).Convert(raw, root)
	want, werr := Convert(raw, root, map[string]bool{"a.js": true})
	if err != nil || werr != nil || string(got) != string(want) {
		t.Fatalf("Convert must delegate to the package Convert with the analysed set: %v %v", err, werr)
	}
}

func prepareThenValidate(t *testing.T, mutate func(root string)) (error, error) {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, twoFiles)
	dir := prepared(t, root)
	if err := os.WriteFile(filepath.Join(dir, "result.sarif"), []byte(okReport(root)), 0o600); err != nil {
		t.Fatal(err)
	}
	mutate(root)
	v := runner.Validation{Root: root, Dir: dir}
	_, verr := (Adapter{}).Validate(v)
	_, cerr := (Adapter{}).Coverage(v)
	return verr, cerr
}

func TestValidateAcceptsUnchangedTree(t *testing.T) {
	verr, cerr := prepareThenValidate(t, func(string) {})
	if verr != nil || cerr != nil {
		t.Fatalf("unchanged tree rejected: validate=%v coverage=%v", verr, cerr)
	}
}

func TestValidateFailsWhenAnalysedFileBecomesSymlink(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.js")
	if err := os.WriteFile(outside, []byte("z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	verr, cerr := prepareThenValidate(t, func(root string) {
		p := filepath.Join(root, "a.js")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, p); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	})
	if verr == nil || cerr == nil {
		t.Fatalf("a regular file swapped for a symlink must fail both: validate=%v coverage=%v", verr, cerr)
	}
}

func TestValidateFailsWhenAnalysedFileIsReplaced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file identity is not compared on windows")
	}
	verr, cerr := prepareThenValidate(t, func(root string) {
		tmp := filepath.Join(root, "new.tmp")
		if err := os.WriteFile(tmp, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(root, "a.js")); err != nil {
			t.Fatal(err)
		}
	})
	if verr == nil || cerr == nil {
		t.Fatalf("a replaced file (new inode) must fail both: validate=%v coverage=%v", verr, cerr)
	}
}

func TestValidateFailsWhenAnalysedFileVanishes(t *testing.T) {
	verr, cerr := prepareThenValidate(t, func(root string) {
		if err := os.Remove(filepath.Join(root, "a.js")); err != nil {
			t.Fatal(err)
		}
	})
	if verr == nil || cerr == nil {
		t.Fatalf("a missing file must fail both: validate=%v coverage=%v", verr, cerr)
	}
}

func TestConvertRejectsFindingOutsideAnalysedSet(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.js": "x\n"})
	msg := `[{"ruleId":"no-eval","severity":2,"message":"m","line":1,"column":1}]`
	if _, err := (Adapter{}).Convert([]byte(report(root, map[string]string{"a.js": msg})), root); err != nil {
		t.Fatalf("finding in the analysed set rejected: %v", err)
	}
	if _, err := (Adapter{}).Convert([]byte(report(root, map[string]string{"other.js": msg})), root); err == nil {
		t.Fatal("finding for a file that is not analysed must fail")
	}
}

func TestEntryIsCJSAndEmbeddedDigest(t *testing.T) {
	if filepath.Ext(entryFile) != ".cjs" {
		t.Fatalf("entry %q must be a .cjs file: the bootstrap confines CommonJS only", entryFile)
	}
	file, content, ok := engines.EmbeddedEntry("eslint-entry.cjs")
	if !ok || file != entryFile {
		t.Fatalf("embedded entry not registered: %q %v", file, ok)
	}
	disk, err := os.ReadFile(entryFile)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(disk) != sha256.Sum256(content) || !bytes.Equal(disk, entryScript) {
		t.Fatal("embedded entry bytes differ from the file")
	}
}
