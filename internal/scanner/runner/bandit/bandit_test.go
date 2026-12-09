package bandit

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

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

func TestArgvIgnoresRepoConfig(t *testing.T) {
	dir := prepared(t, t.TempDir())
	out := filepath.Join(dir, "result.sarif")
	got := Adapter{}.Argv("/x/bandit", "/repo", out)

	if got[0] != "/x/bandit" {
		t.Fatalf("argv[0] = %q", got[0])
	}
	for _, want := range [][2]string{
		{"-r", "."},
		{"-f", "json"},
		{"-o", out},
		{"--ini", filepath.Join(dir, "empty.bandit")},
	} {
		if !hasPair(got, want[0], want[1]) {
			t.Fatalf("argv lacks %s %s: %v", want[0], want[1], got)
		}
	}
	if !slices.Contains(got, "--ignore-nosec") {
		t.Fatalf("argv lacks --ignore-nosec: %v", got)
	}
	for _, a := range got {
		if a == "-c" || strings.HasPrefix(a, "--config") || strings.HasPrefix(a, "-c=") {
			t.Fatalf("argv must never load a config file: %v", got)
		}
	}
}

func hasPair(argv []string, flag, value string) bool {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == flag && argv[i+1] == value {
			return true
		}
	}
	return false
}

func TestSucceededCodes(t *testing.T) {
	a := Adapter{}
	for _, code := range []int{0, 1} {
		if !a.Succeeded(code) {
			t.Fatalf("exit %d must succeed (1 means issues found)", code)
		}
	}
	for _, code := range []int{2, 3, -1, 127} {
		if a.Succeeded(code) {
			t.Fatalf("exit %d must fail", code)
		}
	}
}

func TestApplies(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"py", map[string]string{"a.py": "x=1\n"}, true},
		{"pyi only is look-alike", map[string]string{"a.pyi": "x: int\n"}, true},
		{"notebook only", map[string]string{"n.ipynb": "{}"}, true},
		{"shebang script", map[string]string{"run": "#!/usr/bin/env python3\n"}, true},
		{"no python", map[string]string{"main.go": "package main\n", "README.md": "x"}, false},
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

func TestPrepareInventory(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"a.py":                 "x=1\n",
		"pkg/c.py":             "y=2\n",
		"b.pyi":                "x: int\n",
		"n.ipynb":              "{}",
		"UPPER.PY":             "z=3\n",
		"sub/.git/h.py":        "h=1\n",
		"sub/__pycache__/z.py": "z=1\n",
		"run":                  "#!/usr/bin/env python3\n",
		"notes.txt":            "hello",
	})
	if err := os.Symlink("a.py", filepath.Join(root, "link.py")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	dir := t.TempDir()
	if _, err := (Adapter{}).Prepare(root, dir); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	ini, err := os.ReadFile(filepath.Join(dir, iniName))
	if err != nil {
		t.Fatalf("empty INI not written: %v", err)
	}
	if strings.Contains(string(ini), "skips") || strings.Contains(string(ini), "exclude") {
		t.Fatalf("INI must not configure the scan: %q", ini)
	}

	cov, err := (Adapter{}).Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !cov.Known {
		t.Fatal("coverage must be known")
	}
	wantAnalysed := []string{"a.py", "pkg/c.py"}
	if runtime.GOOS == "windows" {
		wantAnalysed = append(wantAnalysed, "UPPER.PY")
	}
	slices.Sort(wantAnalysed)
	if !slices.Equal(cov.Analysed, wantAnalysed) {
		t.Fatalf("analysed = %v, want %v", cov.Analysed, wantAnalysed)
	}
	want := map[string]string{
		"b.pyi":                reasonStub,
		"n.ipynb":              reasonNotebook,
		"run":                  reasonExtension,
		"sub/.git/h.py":        reasonDefaultExclude,
		"sub/__pycache__/z.py": reasonDefaultExclude,
	}
	if runtime.GOOS != "windows" {
		want["UPPER.PY"] = reasonExtension
	}
	got := map[string]string{}
	for _, s := range cov.Skipped {
		got[s.Path] = s.Reason
	}
	for path, reason := range want {
		if got[path] != reason {
			t.Fatalf("skipped[%s] = %q, want %q (all: %v)", path, got[path], reason, got)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("unexpected skipped entries: %v", got)
	}

	argv := Adapter{}.Argv("/x/bandit", root, filepath.Join(dir, "result.sarif"))
	x := argValue(argv, "-x")
	if !strings.Contains(x, filepath.FromSlash("./link.py")) {
		t.Fatalf("symlink not excluded from the scan: -x %q", x)
	}
}

func TestSymlinkDirectoryIsSkippedAndApplies(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"clean.py": "x=1\n", "target/vulnerable.py": "y=2\n"})
	if err := os.Symlink("target", filepath.Join(root, "linked-dir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	dir := prepared(t, root)
	cov, err := (Adapter{}).Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(cov.Skipped, func(s runner.SkippedFile) bool { return s.Path == "linked-dir" }) {
		t.Fatalf("directory symlink must be excluded without appearing in coverage: %+v", cov.Skipped)
	}
	ok, _, err := (Adapter{}).Applies(root)
	if err != nil || !ok {
		t.Fatalf("Applies for symlinked directory = %v, %v", ok, err)
	}
}

func TestSymlinkOnlyTreeApplies(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("missing.py", filepath.Join(root, "only.py")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	ok, _, err := (Adapter{}).Applies(root)
	if err != nil || !ok {
		t.Fatalf("Applies for only symlink = %v, %v; want true", ok, err)
	}
}

func TestSymlinkExclusionUsesNativeSeparators(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target.py", filepath.Join(root, "nested", "link.py")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	dir := prepared(t, root)
	x := argValue(Adapter{}.Argv("bandit", root, filepath.Join(dir, "result.sarif")), "-x")
	if !strings.Contains(x, filepath.FromSlash("./nested/link.py")) {
		t.Fatalf("-x uses non-native symlink path: %q", x)
	}
}

func TestHostileFilenameRemainsExactInCoverage(t *testing.T) {
	root := t.TempDir()
	hostile := "bad\u202E\uFE0F\u2028name.py"
	writeFiles(t, root, map[string]string{hostile: "x=1\n"})
	dir := prepared(t, root)
	cov, err := (Adapter{}).Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.Analysed) != 1 || cov.Analysed[0] != hostile {
		t.Fatalf("coverage path = %#v, want exact filename %q", cov.Analysed, hostile)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the fake engine is a POSIX shell script")
	}
	exe := filepath.Join(t.TempDir(), "fake-bandit")
	doc := `{"results":[],"errors":[],"metrics":{"_totals":{"nosec":0,"skipped_tests":0},"./` + hostile + `":{"nosec":0,"skipped_tests":0}}}`
	script := "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = -o ]; then shift; out=$1; fi\n  shift\ndone\nprintf '%s' '" + doc + "' > \"$out\"\n"
	if err := os.WriteFile(exe, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := runner.Run(t.Context(), Adapter{}, exe, root, runner.Options{})
	if r.Status != runner.StatusOK || !slices.Equal(r.Coverage.Analysed, []string{hostile}) {
		t.Fatalf("runner did not retain the exact hostile path: status=%s reason=%s coverage=%+v", r.Status, r.Reason, r.Coverage)
	}
	bad := "bad\u202E\uFE0F\u2028name.py"
	err = (Adapter{}).CheckStderrLine("[manager]\tERROR\tcould not read " + bad)
	if err == nil || strings.ContainsAny(err.Error(), "\u202E\uFE0F\u2028") {
		t.Fatalf("hostile stderr was not sanitized: %v", err)
	}
}

func TestCoverageWithSymlinksPassesRunnerValidation(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.py": "x=1\n"})
	if err := os.Symlink("a.py", filepath.Join(root, "link.py")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink("missing", filepath.Join(root, "linked-dir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the fake engine is a POSIX shell script")
	}
	exe := filepath.Join(t.TempDir(), "fake-bandit")
	script := "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = -o ]; then shift; out=$1; fi\n  shift\ndone\nprintf '%s\\n' '{\"results\":[],\"errors\":[],\"metrics\":{\"_totals\":{\"nosec\":0,\"skipped_tests\":0},\"./a.py\":{\"nosec\":0,\"skipped_tests\":0}}}' > \"$out\"\n"
	if err := os.WriteFile(exe, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := runner.Run(t.Context(), Adapter{}, exe, root, runner.Options{})
	if r.Status != runner.StatusOK {
		t.Fatalf("runner rejected symlink coverage: status=%s reason=%s", r.Status, r.Reason)
	}
	if slices.ContainsFunc(r.Coverage.Skipped, func(s runner.SkippedFile) bool { return s.Reason == reasonSymlink }) {
		t.Fatalf("symlinks must not be reported as skipped files: %+v", r.Coverage.Skipped)
	}
}

func TestFilesystemErrorIsSanitizedAtAdapterBoundary(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing\u202Eroot")
	_, _, err := (Adapter{}).Applies(root)
	if err == nil || strings.Contains(err.Error(), "\u202E") {
		t.Fatalf("hostile filesystem error was not sanitized: %v", err)
	}
}

func argValue(argv []string, flag string) string {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == flag {
			return argv[i+1]
		}
	}
	return ""
}

func TestPrepareRefusesUnexcludableSymlinkName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink names differ on windows")
	}
	root := t.TempDir()
	if err := os.Symlink("x", filepath.Join(root, "a,b.py")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := (Adapter{}).Prepare(root, t.TempDir()); err == nil {
		t.Fatal("a symlink whose name Bandit cannot exclude must fail Prepare")
	}
}

// validRun is a Bandit JSON document for a scan of a.py and pkg/c.py.
const validRun = `{
  "results": [],
  "errors": [],
  "metrics": {
    "_totals": {"loc": 2, "nosec": 0, "skipped_tests": 0},
    "./a.py": {"loc": 1, "nosec": 0, "skipped_tests": 0},
    "./pkg/c.py": {"loc": 1, "nosec": 0, "skipped_tests": 0}
  }
}`

func validateWith(t *testing.T, doc string) error {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.py": "x=1\n", "pkg/c.py": "y=2\n"})
	dir := prepared(t, root)
	if err := os.WriteFile(filepath.Join(dir, "result.sarif"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := (Adapter{}).Validate(runner.Validation{Root: root, Dir: dir})
	return err
}

func TestValidatorAcceptsCompleteScan(t *testing.T) {
	if err := validateWith(t, validRun); err != nil {
		t.Fatalf("complete scan rejected: %v", err)
	}
}

func TestValidatorFailsOnErrors(t *testing.T) {
	doc := strings.Replace(validRun, `"errors": []`, `"errors": [{"filename": "./a.py", "reason": "syntax error while parsing AST from file"}]`, 1)
	err := validateWith(t, doc)
	if err == nil || !strings.Contains(err.Error(), "./a.py") {
		t.Fatalf("errors[] must fail naming the file, got %v", err)
	}
}

func TestValidatorFailsOnMissingMetricsFile(t *testing.T) {
	doc := strings.Replace(validRun, `"./pkg/c.py": {"loc": 1, "nosec": 0, "skipped_tests": 0}`, `"_unused": {"loc": 0, "nosec": 0, "skipped_tests": 0}`, 1)
	if err := validateWith(t, doc); err == nil || !strings.Contains(err.Error(), "pkg/c.py") {
		t.Fatalf("file Bandit did not scan must fail naming it, got %v", err)
	}
}

func TestValidatorFailsOnExtraMetricsFile(t *testing.T) {
	doc := strings.Replace(validRun, `"./a.py": {`, `"./evil.py": {"loc": 1, "nosec": 0, "skipped_tests": 0},
    "./a.py": {`, 1)
	if err := validateWith(t, doc); err == nil || !strings.Contains(err.Error(), "evil.py") {
		t.Fatalf("file outside the inventory must fail, got %v", err)
	}
}

func TestValidatorFailsOnNosecOrSkippedTests(t *testing.T) {
	for name, doc := range map[string]string{
		"nosec": strings.Replace(validRun, `"nosec": 0, "skipped_tests": 0},
    "./a.py"`, `"nosec": 1, "skipped_tests": 0},
    "./a.py"`, 1),
		"skipped_tests": strings.Replace(validRun, `"nosec": 0, "skipped_tests": 0},
    "./a.py"`, `"nosec": 0, "skipped_tests": 2},
    "./a.py"`, 1),
		"missing totals": strings.Replace(validRun, `"nosec": 0, "skipped_tests": 0},
    "./a.py"`, `"loc": 2},
    "./a.py"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if doc == validRun {
				t.Fatal("test document did not change")
			}
			if err := validateWith(t, doc); err == nil {
				t.Fatal("must fail")
			}
		})
	}
}

func TestStderrCheckerFailsOnSkippedFiles(t *testing.T) {
	a := Adapter{}
	if err := a.CheckStderrLine("[manager]\tWARNING\tSkipping directory (x), use -r flag to scan contents"); err == nil {
		t.Fatal("skipped-file warning must fail")
	}
	if err := a.CheckStderrLine("[manager]\tERROR\tException occurred when executing tests against a.py."); err == nil {
		t.Fatal("exception warning must fail")
	}
	if err := a.CheckStderrLine("[manager]\tINFO\tinitializing"); err != nil {
		t.Fatalf("info line rejected: %v", err)
	}
}

func TestAdapterIsOutputConverter(t *testing.T) {
	var _ runner.OutputConverter = Adapter{}
	raw := []byte(`{"results": [], "errors": [], "metrics": {}}`)
	got, err := (Adapter{}).Convert(raw, t.TempDir())
	want, werr := ConvertJSON(raw, t.TempDir())
	if err != nil || werr != nil || string(got) != string(want) {
		t.Fatalf("Convert must delegate to ConvertJSON: %v %v", err, werr)
	}
}

func TestStderrCheckerFailsOnAnyModule(t *testing.T) {
	a := Adapter{}
	for _, line := range []string{
		"[tester]\tERROR\tBandit internal error running: B608 on file a.py at line 3: boom",
		"[node_visitor]\tWARNING\tsomething was wrong",
		"[utils]\tERROR\tcould not parse",
		"[manager]\tCRITICAL\tfatal",
		"[blacklisting]\tERROR\tx",
	} {
		if err := a.CheckStderrLine(line); err == nil {
			t.Errorf("%q must fail", line)
		}
	}
	for _, line := range []string{"[tester]\tDEBUG\tx", "[manager]\tINFO\tstarted", "[node_visitor]\tINFO\ty"} {
		if err := a.CheckStderrLine(line); err != nil {
			t.Errorf("%q rejected: %v", line, err)
		}
	}
}

func TestArgvWithoutInventoryIsRejectedSentinel(t *testing.T) {
	got := Adapter{}.Argv("/x/bandit", "/repo", filepath.Join(t.TempDir(), "result.sarif"))
	if len(got) == 0 || got[0] == "/x/bandit" {
		t.Fatalf("argv without an inventory must not start with the engine: %v", got)
	}
	if len(got) != 1 || got[0] != "" {
		t.Fatalf("argv without an inventory must be the empty-command sentinel: %v", got)
	}
}

func prepareThenValidate(t *testing.T, mutate func(root string)) (error, error) {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.py": "x=1\n", "pkg/c.py": "y=2\n"})
	dir := prepared(t, root)
	if err := os.WriteFile(filepath.Join(dir, "result.sarif"), []byte(validRun), 0o600); err != nil {
		t.Fatal(err)
	}
	mutate(root)
	v := runner.Validation{Root: root, Dir: dir}
	_, verr := (Adapter{}).Validate(v)
	_, cerr := (Adapter{}).Coverage(v)
	return verr, cerr
}

func TestValidateFailsWhenAnalysedFileBecomesSymlink(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.py")
	if err := os.WriteFile(outside, []byte("z=3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	verr, cerr := prepareThenValidate(t, func(root string) {
		p := filepath.Join(root, "a.py")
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
		if err := os.WriteFile(tmp, []byte("x=1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(root, "a.py")); err != nil {
			t.Fatal(err)
		}
	})
	if verr == nil || cerr == nil {
		t.Fatalf("a replaced file (new inode) must fail both: validate=%v coverage=%v", verr, cerr)
	}
}

func TestValidateFailsWhenAnalysedFileVanishes(t *testing.T) {
	verr, cerr := prepareThenValidate(t, func(root string) {
		if err := os.Remove(filepath.Join(root, "a.py")); err != nil {
			t.Fatal(err)
		}
	})
	if verr == nil || cerr == nil {
		t.Fatalf("a missing file must fail both: validate=%v coverage=%v", verr, cerr)
	}
}

func TestValidateAcceptsUnchangedTree(t *testing.T) {
	verr, cerr := prepareThenValidate(t, func(string) {})
	if verr != nil || cerr != nil {
		t.Fatalf("unchanged tree rejected: validate=%v coverage=%v", verr, cerr)
	}
}

func TestConvertRejectsFindingOutsideAnalysedSet(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a.py": "x=1\n"})
	doc := func(file string) []byte {
		return []byte(`{"results":[{"test_id":"B101","test_name":"assert_used","issue_severity":"LOW","issue_confidence":"HIGH","issue_text":"t","filename":"` + file + `","line_number":1,"col_offset":0}],"errors":[],"metrics":{}}`)
	}
	if _, err := (Adapter{}).Convert(doc("./a.py"), root); err != nil {
		t.Fatalf("finding in the analysed set rejected: %v", err)
	}
	if _, err := (Adapter{}).Convert(doc("./other.py"), root); err == nil {
		t.Fatal("finding for a file that is not analysed must fail")
	}
}
