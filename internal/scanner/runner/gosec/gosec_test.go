package gosec

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/golang"
	"gatelo/internal/scanner/sarif"
)

const spike = "../golang/testdata/spike"

func TestArgv(t *testing.T) {
	mod := t.TempDir()
	if err := os.WriteFile(filepath.Join(mod, "go.mod"), []byte("module m\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := Adapter{}.Argv("/x/gosec", mod, "/tmp/o.sarif")
	if bad := (Adapter{}).Argv("/x/gosec", "/nonexistent", "/o"); bad[len(bad)-2] != "-exclude-dir=." {
		t.Fatalf("layout error must fail closed: %v", bad)
	}
	want := []string{"/x/gosec", "-fmt", "sarif", "-out", "/tmp/o.sarif", "-stdout", "-verbose", "json",
		"-no-fail", "-tests", "-nosec", "-exclude-generated=false", "./..."}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if (Adapter{}).Name() != "gosec" {
		t.Fatal("name")
	}
	// SARIF goes to -out; stdout carries the JSON report Validate reads.
	if sr, ok := any(Adapter{}).(runner.StdoutReporter); !ok || sr.Stdout() != runner.StdoutCapture {
		t.Fatal("gosec stdout must be captured")
	}
}

func TestArgvExcludedNestedModule(t *testing.T) {
	root := t.TempDir()
	for f, body := range map[string]string{
		"go.mod":            "module m\n\ngo 1.22\n",
		"a.go":              "package m\n",
		"spikes/ts/go.mod":  "module ts\n\ngo 1.22\n",
		"spikes/ts/main.go": "package main\n",
	} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := Adapter{Exclude: []string{"spikes/**"}}.Argv("/x/gosec", root, "/tmp/o.sarif")
	if n := len(got); got[n-1] != "./..." || got[n-2] != `-exclude-dir=^(\./)?spikes/ts(/|$)` {
		t.Fatalf("%v", got)
	}
}

func TestSucceeded(t *testing.T) {
	for code, want := range map[int]bool{0: true, 1: false, 2: false, -1: false} {
		if got := (Adapter{}).Succeeded(code); got != want {
			t.Errorf("Succeeded(%d) = %v", code, got)
		}
	}
}

func TestCheckStderrLine(t *testing.T) {
	const ssa = "[gosec] 2026/12/08 23:52:04 Error building the SSA representation of the package m: package m has type errors, skipping SSA analysis, no ssa result"
	for _, line := range []string{ssa, ssa + "\r", ssa + "\r\n", ssa + "\n"} {
		err := (Adapter{}).CheckStderrLine(line)
		if err == nil || !strings.HasPrefix(err.Error(), "gosec could not load a package: [gosec]") ||
			strings.ContainsAny(err.Error(), "\r\n") {
			t.Errorf("%q: %v", line, err)
		}
	}
	offline := "[gosec] 2026/12/08 23:52:04 Error building the SSA representation of the package m: missing go.sum entry for module providing package x"
	if err := (Adapter{}).CheckStderrLine(offline); err == nil || !strings.Contains(err.Error(), "dependencies not available offline") {
		t.Errorf("offline hint: %v", err)
	}
	for _, line := range []string{
		"", "\r",
		"[gosec] 2026/12/08 23:52:04 Including rules: default",
		"[gosec] 2026/12/08 23:52:04 Import directory: ROOT/buildtag/ign",
		"[gosec] 2026/12/08 23:52:04 Checking package: m",
		"[gosec] 2026/12/08 23:52:04 Checking file: ROOT/finding/m.go\r",
	} {
		if err := (Adapter{}).CheckStderrLine(line); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
}

func props(t *testing.T, tags []string, precision string) map[string]json.RawMessage {
	t.Helper()
	m := map[string]json.RawMessage{}
	if tags != nil {
		b, _ := json.Marshal(tags)
		m["tags"] = b
	}
	if precision != "" {
		b, _ := json.Marshal(precision)
		m["precision"] = b
	}
	return m
}

func TestEngineSeverity(t *testing.T) {
	cases := []struct {
		sev, conf string
		want      model.Severity
	}{
		{"HIGH", "HIGH", model.SeverityCritical},
		{"HIGH", "MEDIUM", model.SeverityCritical},
		{"HIGH", "LOW", model.SeverityMajor},
		{"MEDIUM", "HIGH", model.SeverityMajor},
		{"MEDIUM", "MEDIUM", model.SeverityMinor},
		{"MEDIUM", "LOW", model.SeverityMinor},
		{"LOW", "HIGH", model.SeverityMinor},
		{"LOW", "MEDIUM", model.SeverityMinor},
		{"LOW", "LOW", model.SeverityInfo},
	}
	for _, c := range cases {
		got, err := Adapter{}.EngineSeverity(model.Finding{}, sarif.Origin{
			RuleProperties: props(t, []string{"security", c.sev}, strings.ToLower(c.conf))})
		if err != nil || got != c.want {
			t.Errorf("%s/%s = %q, %v; want %q", c.sev, c.conf, got, err, c.want)
		}
	}
	bad := []sarif.Origin{
		{},
		{RuleProperties: props(t, []string{"security"}, "high")},
		{RuleProperties: props(t, []string{"security", "HIGH"}, "")},
		{RuleProperties: props(t, []string{"security", "HIGH"}, "certain")},
		{RuleProperties: props(t, []string{"HIGH", "LOW"}, "high")},
		{RuleProperties: map[string]json.RawMessage{"tags": json.RawMessage(`"HIGH"`), "precision": json.RawMessage(`"high"`)}},
	}
	for i, o := range bad {
		if got, err := (Adapter{}).EngineSeverity(model.Finding{}, o); err == nil {
			t.Errorf("case %d accepted as %q", i, got)
		}
	}
}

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

func fixture(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join(spike, "fixtures", name)
	root := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		write(t, root, map[string]string{strings.TrimSuffix(e.Name(), ".txt"): string(data)})
	}
	return root
}

// fakeEngine replays a spike case: stderr.txt to stderr, gosec.sarif to -out.
func fakeEngine(t *testing.T, caseDir string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script engine")
	}
	abs, err := filepath.Abs(caseDir)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "gosec")
	body := "#!/bin/sh\nwhile [ \"$1\" != -out ]; do shift; done\nout=$2\n" +
		"/bin/cat '" + abs + "/stderr.txt' >&2\n/bin/cat '" + abs + "/gosec.sarif' > \"$out\"\n" +
		"printf '%s' '" + cleanJSON + "'\n"
	if err := os.WriteFile(exe, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return exe
}

// cleanJSON is the -verbose json report of a one-file tree with no load error.
const cleanJSON = `{"Golang errors":{},"Issues":[],"Stats":{"files":1,"lines":5,"nosec":0,"found":0},"GosecVersion":"2.30.0"}`

func runtimes(t *testing.T) map[string]string {
	restore := golang.SetGoListRunnerForTesting(func(_ context.Context, root, _ string, _ []string) ([]byte, error) {
		inv, err := golang.Scan(root, nil)
		if err != nil {
			return nil, err
		}
		groups := map[string][]string{}
		for _, f := range inv.Analysed {
			dir := filepath.Join(root, filepath.Dir(filepath.FromSlash(f)))
			groups[dir] = append(groups[dir], filepath.Base(f))
		}
		var out []byte
		for dir, files := range groups {
			b, _ := json.Marshal(map[string]any{"Dir": dir, "GoFiles": files})
			out = append(out, b...)
			out = append(out, '\n')
		}
		return out, nil
	})
	t.Cleanup(restore)
	rt := t.TempDir()
	write(t, rt, map[string]string{"go/VERSION": "go1.27.5\n"})
	if err := os.MkdirAll(filepath.Join(rt, "go", "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"go": rt}
}

func TestGoldenSpikeSARIF(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	type want struct {
		rule string
		sev  model.Severity
	}
	cases := []struct {
		name   string
		status runner.Status
		reason string
		want   []want
	}{
		{"finding", runner.StatusOK, "", []want{{"G101", model.SeverityMajor}, {"G104", model.SeverityMinor}}},
		// -nosec: #nosec comments do not hide findings.
		{"nosec", runner.StatusOK, "", []want{{"G101", model.SeverityMajor}, {"G104", model.SeverityMinor}}},
		{"clean", runner.StatusOK, "", nil},
		{"syntaxerr", runner.StatusFailed, "gosec could not load a package", nil},
		{"missingdep", runner.StatusFailed, "gosec could not load a package", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := fixture(t, c.name)
			exe := fakeEngine(t, filepath.Join(spike, "gosec", c.name))
			r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{Runtimes: runtimes(t)})
			if r.Status != c.status || !strings.Contains(r.Reason, c.reason) {
				t.Fatalf("%+v", r)
			}
			if c.status != runner.StatusOK {
				return
			}
			var got []want
			for _, f := range r.Findings {
				got = append(got, want{f.EngineRuleID, f.Severity})
				if f.Location.Path != "m.go" {
					t.Errorf("path %q", f.Location.Path)
				}
			}
			slices.SortFunc(got, func(a, b want) int { return strings.Compare(a.rule, b.rule) })
			if !slices.Equal(got, c.want) {
				t.Fatalf("findings %v, want %v", got, c.want)
			}
			if !r.Coverage.Known || !slices.Equal(r.Coverage.Analysed, []string{"m.go"}) || r.Partial {
				t.Fatalf("coverage %+v partial=%v", r.Coverage, r.Partial)
			}
		})
	}
}

func TestPrepareEnvCoverage(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.27\n", "a.go": "package m\n", "vendor/modules.txt": "# x\n", "testdata/x.go": "package x\n"})
	dir := t.TempDir()
	a := Adapter{}
	if _, err := a.Prepare(root, dir); err != nil {
		t.Fatal(err)
	}
	rts := runtimes(t)
	env, err := a.Env(runner.EnvInput{Dir: dir, Runtimes: rts})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GOPROXY=off", "GOFLAGS=-mod=vendor", "GOROOT=" + filepath.Join(rts["go"], "go"),
		"GOMODCACHE=" + filepath.Join(dir, "gopath", "pkg", "mod")} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %s", want)
		}
	}
	cov, err := a.Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !cov.Known || !slices.Equal(cov.Analysed, []string{"a.go"}) || len(cov.Skipped) != 1 {
		t.Fatalf("%+v", cov)
	}
	exe := fakeEngine(t, filepath.Join(spike, "gosec", "clean"))
	r := runner.Run(context.Background(), a, exe, root, runner.Options{Runtimes: rts})
	if r.Status != runner.StatusOK || !r.Partial {
		t.Fatalf("%+v", r)
	}
}

func TestPrepareFails(t *testing.T) {
	t.Setenv("GATELO_GOMODCACHE", "")
	root := t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.27\n", "a.go": "package m\n", "sub/go.mod": "module s\n"})
	if _, err := (Adapter{}).Prepare(root, t.TempDir()); err == nil || !strings.Contains(err.Error(), "sub/go.mod") {
		t.Fatalf("%v", err)
	}
	// go directive newer than the pinned toolchain: fails before the engine starts.
	root = t.TempDir()
	write(t, root, map[string]string{"go.mod": "module m\n\ngo 1.99\n", "a.go": "package m\n"})
	exe := fakeEngine(t, filepath.Join(spike, "gosec", "clean"))
	r := runner.Run(context.Background(), Adapter{}, exe, root, runner.Options{Runtimes: runtimes(t)})
	if r.Status != runner.StatusFailed || !strings.Contains(r.Reason, "module requires go 1.99") {
		t.Fatalf("%+v", r)
	}
}

func TestApplies(t *testing.T) {
	root := t.TempDir()
	if ok, _, err := (Adapter{}).Applies(root); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	write(t, root, map[string]string{"a/b.go": "package b\n"})
	if ok, _, err := (Adapter{}).Applies(root); !ok || err != nil {
		t.Fatalf("go file: %v %v", ok, err)
	}
}

// prepared returns a Prepare'd run dir for a tree of nFiles Go files (a.go ...).
func prepared(t *testing.T, nFiles int) (root, dir string) {
	t.Helper()
	t.Setenv("GATELO_GOMODCACHE", "")
	root = t.TempDir()
	files := map[string]string{"go.mod": "module m\n\ngo 1.27\n"}
	for i := range nFiles {
		files[string(rune('a'+i))+".go"] = "package m\n"
	}
	write(t, root, files)
	dir = t.TempDir()
	if _, err := (Adapter{}).Prepare(root, dir); err != nil {
		t.Fatal(err)
	}
	return root, dir
}

func TestValidate(t *testing.T) {
	spikeJSON := func(name string) string {
		b, err := os.ReadFile(filepath.Join(spike, "gosec", name, "gosec.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cases := []struct {
		name   string
		files  int
		stdout string
		want   string // "" = ok, else substring of the error
	}{
		{"clean", 1, cleanJSON, ""},
		{"more files counted than inventoried", 1, strings.Replace(cleanJSON, `"files":1`, `"files":3`, 1), ""},
		{"syntax error", 1, spikeJSON("syntaxerr-fmtjson"), "gosec could not load"},
		{"missing dependency", 1, spikeJSON("missingdep-fmtjson"), "gosec could not load missingdep/m.go: could not import example.org/ext"},
		{"fewer files visited", 3, strings.Replace(cleanJSON, `"files":1`, `"files":2`, 1), "gosec visited 2 files, but the tree has 3"},
		{"nothing visited", 1, strings.Replace(cleanJSON, `"files":1`, `"files":0`, 1), "gosec visited 0 files, but the tree has 1"},
		{"no stdout", 1, "", "gosec report"},
		{"not json", 1, "[gosec] oops", "gosec report"},
		{"no stats", 1, `{"Golang errors":{},"Issues":[]}`, "gosec report"},
		{"offline hint", 1, `{"Golang errors":{"ROOT/m.go":[{"line":3,"column":8,"error":"missing go.sum entry for module providing package x"}]},"Stats":{"files":1}}`,
			"dependencies not available offline"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, dir := prepared(t, c.files)
			stdout := strings.ReplaceAll(c.stdout, "ROOT", jsonStr(root))
			_, err := (Adapter{}).Validate(runner.Validation{Root: root, Dir: dir, Stdout: []byte(stdout)})
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err=%v, want %q", err, c.want)
			}
		})
	}
}

func TestValidateErrorNamesFirstPathSorted(t *testing.T) {
	root, dir := prepared(t, 1)
	stdout := `{"Golang errors":{"` + jsonStr(filepath.Join(root, "z.go")) + `":[{"line":1,"column":1,"error":"zzz"}],"` + jsonStr(filepath.Join(root, "b.go")) + `":[{"line":2,"column":3,"error":"bbb"},{"line":4,"column":5,"error":"ccc"}]},"Stats":{"files":1}}`
	_, err := (Adapter{}).Validate(runner.Validation{Root: root, Dir: dir, Stdout: []byte(stdout)})
	if err == nil || !strings.Contains(err.Error(), "b.go") || !strings.Contains(err.Error(), "bbb") || strings.Contains(err.Error(), "zzz") {
		t.Fatalf("err=%v", err)
	}
}

// jsonStr escapes s for use inside a JSON string literal (Windows paths hold backslashes).
func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// TestExcludeDirPattern feeds the pattern through gosec's own transformation
// (slashes escaped, wrapped in optional separators) and checks siblings stay.
func TestExcludeDirPattern(t *testing.T) {
	pat := excludeDirPattern("spikes/ts")
	re := regexp.MustCompile(`([\\/])?` + strings.ReplaceAll(pat, "/", `\/`) + `([\\/])?`)
	for p, want := range map[string]bool{
		"spikes/ts": true, "spikes/ts/sub": true, "./spikes/ts": true,
		"spikes/ts2": false, "other/spikes/ts": false, "spikes": false,
	} {
		if re.MatchString(p) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
	if !regexp.MustCompile(excludeDirPattern("a.b[1")).MatchString("a.b[1") {
		t.Error("metacharacters must be quoted")
	}
}
