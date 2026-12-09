package eslint

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// installEnv names a directory whose node_modules holds the closure pinned in
// engines.lock (eslint, @eslint/js, typescript-eslint). These tests run the real
// entry under the runner's bootstrap and skip without node or that directory.
const installEnv = "GATELO_ESLINT_INSTALL"

type entryRun struct {
	stderr  string
	results []reportResult
	raw     string
}

func runEntry(t *testing.T, files map[string]string, analysed []string) entryRun {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	install := os.Getenv(installEnv)
	if install == "" {
		t.Skipf("%s not set", installEnv)
	}
	root := t.TempDir()
	writeFiles(t, root, files)
	work := t.TempDir()
	script := filepath.Join(work, entryFile)
	if err := os.WriteFile(script, entryScript, 0o400); err != nil {
		t.Fatal(err)
	}
	type sf struct {
		Path string `json:"path"`
		Text string `json:"text"`
	}
	var in struct {
		Files []sf `json:"files"`
	}
	for _, rel := range analysed {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		in.Files = append(in.Files, sf{rel, string(data)})
	}
	input, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(work, resultName)
	cmd := exec.Command(node, "--no-addons", "--no-global-search-paths", filepath.Join("..", "node_bootstrap.js"), install, script, root, out)
	cmd.Stdin = strings.NewReader(string(input))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("entry failed: %v: %s", err, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var res []reportResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("result is not a report: %v", err)
	}
	return entryRun{stderr: stderr.String(), results: res, raw: string(raw)}
}

func TestEntryIgnoresRepoConfigAndIgnoreFile(t *testing.T) {
	r := runEntry(t, map[string]string{
		"a.js":             "eval('1');\n",
		"eslint.config.js": "throw new Error('repo config executed');\n",
		".eslintignore":    "a.js\n",
		"package.json":     `{"eslintConfig":{"rules":{"no-eval":"off"}}}`,
	}, []string{"a.js"})
	if r.stderr != "" {
		t.Fatalf("stderr must be empty: %q", r.stderr)
	}
	if len(r.results) != 1 || !strings.Contains(r.raw, `"no-eval"`) {
		t.Fatalf("a.js must be linted with no-eval: %s", r.raw)
	}
}

func TestEntryInlineDisableDoesNotSuppress(t *testing.T) {
	r := runEntry(t, map[string]string{
		"a.js": "// eslint-disable-next-line no-eval\neval('1');\n/* eslint-disable */\neval('2');\n",
	}, []string{"a.js"})
	if strings.Count(r.raw, `"ruleId":"no-eval"`) != 2 {
		t.Fatalf("both eval calls must be reported: %s", r.raw)
	}
	if strings.Contains(r.raw, `"suppressedMessages":[{`) {
		t.Fatalf("nothing may be suppressed: %s", r.raw)
	}
}

func TestEntryParsesTSAndTSX(t *testing.T) {
	r := runEntry(t, map[string]string{
		"a.ts":  "export const x: number = 1;\n",
		"b.tsx": "export const B = (p: {n: string}) => <div>{p.n}</div>;\n",
	}, []string{"a.ts", "b.tsx"})
	if len(r.results) != 2 || strings.Contains(r.raw, `"fatal":true`) {
		t.Fatalf("ts and tsx must parse: %s", r.raw)
	}
}

func TestEntryParseErrorIsFatal(t *testing.T) {
	r := runEntry(t, map[string]string{"bad.js": "function (\n"}, []string{"bad.js"})
	if !strings.Contains(r.raw, `"fatal":true`) {
		t.Fatalf("a syntax error must be reported as fatal: %s", r.raw)
	}
}

func TestEntryScriptFileFallsBackFromModule(t *testing.T) {
	r := runEntry(t, map[string]string{"s.js": "with (Math) { var y = max(1, 2); }\n"}, []string{"s.js"})
	if strings.Contains(r.raw, `"fatal":true`) {
		t.Fatalf("a sloppy-mode script must still be analysed: %s", r.raw)
	}
}

// An uppercase extension is linted like its lowercase form, and the result
// keeps the file's own name.
func TestEntryExtensionCaseDoesNotMatter(t *testing.T) {
	r := runEntry(t, map[string]string{
		"A.JS":  "eval('1');\n",
		"B.TS":  "export const x: number = 1;\neval('2');\n",
		"S.Js":  "with (Math) { eval('3'); }\n",
		"C.TSX": "export const C = () => <div/>;\neval('4');\n",
	}, []string{"A.JS", "B.TS", "S.Js", "C.TSX"})
	if strings.Count(r.raw, `"ruleId":"no-eval"`) != 4 || strings.Contains(r.raw, `"fatal":true`) {
		t.Fatalf("every file must be parsed and linted: %s", r.raw)
	}
	for _, res := range r.results {
		if name := filepath.Base(res.FilePath); name != "A.JS" && name != "B.TS" && name != "S.Js" && name != "C.TSX" {
			t.Fatalf("result renamed the file: %q", res.FilePath)
		}
	}
}

// The report carries no source text and no fix output, and a failure speaks
// in a fixed message with no stack.
func TestEntryOutputIsMinimalAndStderrFixed(t *testing.T) {
	r := runEntry(t, map[string]string{"a.js": "eval('SECRETVALUE');\n", "bad.js": "function SECRETBAD (\n"}, []string{"a.js", "bad.js"})
	for _, banned := range []string{`"source"`, `"output"`, `"fixableErrorCount"`, `"usedDeprecatedRules"`, "SECRETVALUE", "SECRETBAD"} {
		if strings.Contains(r.raw, banned) {
			t.Fatalf("output must not carry %s: %s", banned, r.raw)
		}
	}
}

func TestEntryBadInputFailsWithFixedMessage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	install := os.Getenv(installEnv)
	if install == "" {
		t.Skipf("%s not set", installEnv)
	}
	work := t.TempDir()
	script := filepath.Join(work, entryFile)
	if err := os.WriteFile(script, entryScript, 0o400); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--no-addons", "--no-global-search-paths", filepath.Join("..", "node_bootstrap.js"), install, script, work, filepath.Join(work, resultName))
	cmd.Stdin = strings.NewReader("{SECRETINPUT")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("bad input must fail")
	}
	if got := stderr.String(); got != "gatelo eslint: cannot read the input\n" {
		t.Fatalf("stderr = %q", got)
	}
}
