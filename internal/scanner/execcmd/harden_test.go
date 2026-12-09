package execcmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// wantErr collects and requires a failure mentioning substr.
func wantErr(t *testing.T, f fx, substr string, ps ...proj) {
	t.Helper()
	_, err := f.collect(t, 0, ps...)
	if err == nil {
		t.Fatalf("accepted, want error containing %q", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("error %q does not mention %q", err, substr)
	}
	if _, err := os.Stat(filepath.Join(f.out, "bundle.json")); err == nil {
		t.Error("bundle.json written despite failure")
	}
}

func TestPinnedAnalyzersByHash(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "p", "Microsoft.CodeAnalysis.NetAnalyzers.dll")
	cs := filepath.Join(dir, "p", "cs", "Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll")
	imposter := filepath.Join(dir, "q", "Microsoft.CodeAnalysis.NetAnalyzers.dll")
	put(t, main, "main")
	put(t, cs, "cs")
	put(t, imposter, "other")
	pins := []string{shaHex([]byte("main")), shaHex([]byte("cs"))}
	cases := map[string]struct {
		analyzers []string
		pins      []string
		ok        bool
	}{
		"exact":            {[]string{main, cs}, pins, true},
		"same-name-other":  {[]string{imposter, cs}, pins, false},
		"extra-same-name":  {[]string{main, cs, imposter}, pins, false},
		"no-csharp":        {[]string{main}, pins, false},
		"no-main":          {[]string{cs}, pins, false},
		"unreadable":       {[]string{netAnalyzer, cs}, pins, false},
		"no-pins-supplied": {[]string{main, cs}, nil, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			p := f.good("k1", "a.cs")
			p.analyzer = c.analyzers
			writeProj(t, f.out, f.start, p)
			_, err := Collect(CollectOptions{Root: f.root, Out: f.out, Start: f.start, PinnedSHA256: c.pins})
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

func TestSDKAnalyzersNeedBoth(t *testing.T) {
	f := newFx(t, "a.cs")
	p := f.good("k1", "a.cs")
	p.analyzer = []string{netAnalyzer}
	wantErr(t, f, "CSharp.NetAnalyzers", p)
}

func TestAnalyzerFailureDiagnostics(t *testing.T) {
	for _, id := range []string{"AD0001", "CS8032", "CS8034", "CS8040", "CS9057"} {
		t.Run(id, func(t *testing.T) {
			f := newFx(t, "a.cs")
			p := f.good("k1", "a.cs")
			p.sarif = sarifDoc(`{"ruleId":"` + id + `","level":"warning","message":{"text":"boom"}}`)
			wantErr(t, f, id, p)
		})
	}
}

func TestMarkerBinding(t *testing.T) {
	cases := map[string]string{
		"project": "project=/other/b.csproj\ntfm=net10.0\n",
		"tfm":     "project=APP\ntfm=net8.0\n",
		"no-tfm":  "project=APP\n",
		"garbage": "nonsense\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			writeProj(t, f.out, f.start, f.good("k1", "a.cs"))
			put(t, filepath.Join(f.out, "started", "k1.txt"), strings.ReplaceAll(body, "APP", abs(f.root, "app.csproj")))
			if _, err := Collect(CollectOptions{Root: f.root, Out: f.out, Start: f.start, SDKAnalyzers: true}); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("errorlog-elsewhere", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.extra = []string{"errorlog=/elsewhere/k1.sarif,version=2.1"}
		wantErr(t, f, "ErrorLog", p)
	})
	t.Run("orphan-sarif", func(t *testing.T) {
		f := newFx(t, "a.cs")
		put(t, filepath.Join(f.out, "sarif", "k9.sarif"), sarifDoc(""))
		wantErr(t, f, "k9", f.good("k1", "a.cs"))
	})
}

func overrides(id, config string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"csc","rules":` + ruleList() + `}},"invocations":[{"executionSuccessful":true,` +
		`"ruleConfigurationOverrides":[{"descriptor":{"id":"` + id + `"},"configuration":` + config + `}]}],"results":[]}]}`
}

func TestDisabledRuleFailsCompleteness(t *testing.T) {
	t.Run("override-disabled", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = overrides("CA2100", `{"enabled":false}`)
		wantErr(t, f, "CA2100", p)
	})
	t.Run("override-level-none", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = overrides("CA2100", `{"level":"none"}`)
		wantErr(t, f, "CA2100", p)
	})
	t.Run("override-other-set-ok", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = overrides("IDE0001", `{"enabled":false}`)
		if _, err := f.collect(t, 0, p); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no-ca-rules-loaded", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"csc","rules":[]}},"results":[]}]}`
		wantErr(t, f, "no CA rule", p)
	})
	manifestCases := map[string]struct{ line, want string }{
		"warninglevel-0":      {"warninglevel=0", "WarningLevel"},
		"analysislevel-none":  {"analysislevel=None", "AnalysisLevel"},
		"analysislevel-tail":  {"analysislevel=latest-none", "AnalysisLevel"},
		"effective-nowarn":    {"nowarn=1701|ca2100", "CA2100"},
		"effective-nowarn-ad": {"nowarn=AD0001", "AD0001"},
	}
	for name, c := range manifestCases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			p := f.good("k1", "a.cs")
			p.extra = []string{c.line}
			wantErr(t, f, c.want, p)
		})
	}
}

func TestAnalyzerConfigPolicy(t *testing.T) {
	cases := map[string]struct {
		body, want string // want "" means accepted
	}{
		"rule-none":         {"[*.cs]\ndotnet_diagnostic.CA2100.severity = none\n", "CA2100"},
		"bom-first-key":     {"\ufeffdotnet_diagnostic.CA2100.severity = none\n", "CA2100"},
		"mixed-case":        {"[*.cs]\nDotNet_Diagnostic.ca2100.SEVERITY = Silent\n", "CA2100"},
		"category":          {"[*.cs]\ndotnet_analyzer_diagnostic.category-Security.severity = none\n", "category-security"},
		"bulk":              {"is_global = true\ndotnet_analyzer_diagnostic.severity = none\n", "dotnet_analyzer_diagnostic"},
		"generated-code":    {"[*.cs]\nGenerated_Code = TRUE\n", "generated_code"},
		"ide-rule-ok":       {"[*.cs]\ndotnet_diagnostic.IDE0001.severity = none\n", ""},
		"style-category-ok": {"[*.cs]\ndotnet_analyzer_diagnostic.category-Style.severity = none\n", ""},
		"colon":             {"dotnet_diagnostic.CA2100.severity: none\n", "CA2100"},
		"inline-comment":    {"dotnet_diagnostic.CA2100.severity = none # why\n", "CA2100"},
		"utf16":             {"\xff\xfer\x00", "encoding"},
		"warning-ok":        {"[*.cs]\ndotnet_diagnostic.CA2100.severity = warning\n", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			// Any file name, anywhere: what counts is that the compiler received it.
			cfg := filepath.Join(t.TempDir(), "outside.settings")
			put(t, cfg, c.body)
			p := f.good("k1", "a.cs")
			p.extra = []string{"editorconfig=" + cfg}
			if c.want != "" {
				wantErr(t, f, c.want, p)
			} else if _, err := f.collect(t, 0, p); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("sdk-shipped-config-exempt", func(t *testing.T) {
		f := newFx(t, "a.cs")
		sdks := t.TempDir()
		cfg := filepath.Join(sdks, "analysislevel_10_all.globalconfig")
		put(t, cfg, "dotnet_diagnostic.CA1516.severity = none\n")
		p := f.good("k1", "a.cs")
		p.extra = []string{"sdkspath=" + sdks, "editorconfig=" + cfg}
		if _, err := f.collect(t, 0, p); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("sdk-none-mode-not-exempt", func(t *testing.T) {
		f := newFx(t, "a.cs")
		sdks := t.TempDir()
		cfg := filepath.Join(sdks, "analysislevel_10_none.globalconfig")
		put(t, cfg, "dotnet_diagnostic.CA2100.severity = none\n")
		p := f.good("k1", "a.cs")
		p.extra = []string{"sdkspath=" + sdks, "editorconfig=" + cfg}
		wantErr(t, f, "CA2100", p)
	})
	t.Run("unreadable-config", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.extra = []string{"editorconfig=" + filepath.Join(f.root, "gone.editorconfig")}
		wantErr(t, f, "gone.editorconfig", p)
	})
	for name, body := range map[string]string{
		"ruleset-rule":       `<RuleSet><Rules><Rule Id="CA2100" Action="None"/></Rules></RuleSet>`,
		"ruleset-includeall": `<RuleSet><IncludeAll Action="Hidden"/></RuleSet>`,
		"ruleset-include":    `<RuleSet><Include Path="other.ruleset" Action="Default"/></RuleSet>`,
		"ruleset-malformed":  `<RuleSet`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			put(t, abs(f.root, "x.ruleset"), body)
			p := f.good("k1", "a.cs")
			p.extra = []string{"ruleset=" + abs(f.root, "x.ruleset")}
			wantErr(t, f, "ruleset", p)
		})
	}
}

func TestBundleBindsSourcesAndConfig(t *testing.T) {
	f := newFx(t, "a.cs", "b.cs")
	put(t, abs(f.root, ".editorconfig"), "root = true\n")
	b, err := f.collect(t, 0, f.good("k1", "a.cs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"a.cs", "b.cs"} {
		if b.Sources[s] != shaHex([]byte("// "+s+"\n")) {
			t.Errorf("Sources[%s] = %q", s, b.Sources[s])
		}
	}
	if b.Configs[".editorconfig"] != shaHex([]byte("root = true\n")) {
		t.Errorf("Configs = %v", b.Configs)
	}
	if b.InjectionSHA256 == "" || b.InjectionSHA256 != InjectionDigest() {
		t.Errorf("InjectionSHA256 = %q", b.InjectionSHA256)
	}
}

func TestSourceChangedSinceCompileFails(t *testing.T) {
	f := newFx(t, "a.cs")
	writeProj(t, f.out, f.start, f.good("k1", "a.cs"))
	put(t, abs(f.root, "a.cs"), "changed\n")
	if _, err := Collect(CollectOptions{Root: f.root, Out: f.out, Start: f.start, SDKAnalyzers: true}); err == nil {
		t.Fatal("accepted")
	}
}

func TestPrimaryAndSecondaryLocations(t *testing.T) {
	related := func(uri string) string {
		return `"relatedLocations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"},"region":{"startLine":1}}}]`
	}
	t.Run("secondary-outside-kept", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = sarifDoc(result(fileURI(abs(f.root, "a.cs")), 2, related("file:///elsewhere/x.cs")))
		b, err := f.collect(t, 0, p)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(f.out, "merged.sarif"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"ruleId":"CA2100"`) || strings.Contains(string(data), "elsewhere") {
			t.Errorf("merged = %s", data)
		}
		if b.Dropped["related-outside-root"] != 1 {
			t.Errorf("Dropped = %v", b.Dropped)
		}
	})
	for name, uri := range map[string]string{
		"outside":     "file:///elsewhere/x.cs",
		"remapped":    "/_/a.cs",
		"not-on-disk": "nowhere/a.cs",
		"empty":       "",
		"dotdot":      "../a.cs",
	} {
		t.Run("primary-"+name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			p := f.good("k1", "a.cs")
			p.sarif = sarifDoc(result(uri, 1, ""))
			wantErr(t, f, "primary location", p)
		})
	}
	t.Run("primary-generated-dropped", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = sarifDoc(result(fileURI(abs(f.root, "obj/Debug/generated/x.g.cs")), 1, ""))
		b, err := f.collect(t, 0, p)
		if err != nil {
			t.Fatal(err)
		}
		if b.Dropped["not-in-inventory"] != 1 {
			t.Errorf("Dropped = %v", b.Dropped)
		}
	})
}

func TestStrictInvocations(t *testing.T) {
	doc := func(inv string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"csc","rules":` + ruleList() + `}},"invocations":` + inv + `,"results":[]}]}`
	}
	for name, inv := range map[string]string{
		"null":          `null`,
		"empty":         `[]`,
		"not-array":     `{"executionSuccessful":true}`,
		"null-element":  `[null]`,
		"missing-flag":  `[{}]`,
		"string-flag":   `[{"executionSuccessful":"true"}]`,
		"second-failed": `[{"executionSuccessful":true},{"executionSuccessful":false}]`,
		"error-notice":  `[{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error","message":{"text":"crash"}}]}]`,
		"loader-notice": `[{"executionSuccessful":true,"toolConfigurationNotifications":[{"descriptor":{"id":"CS8034"},"message":{"text":"load"}}]}]`,
		"bad-notices":   `[{"executionSuccessful":true,"toolExecutionNotifications":"x"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			p := f.good("k1", "a.cs")
			p.sarif = doc(inv)
			if _, err := f.collect(t, 0, p); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("absent-ok", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"csc","rules":` + ruleList() + `}},"results":[]}]}`
		if _, err := f.collect(t, 0, p); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("warning-surfaced", func(t *testing.T) {
		f := newFx(t, "a.cs")
		p := f.good("k1", "a.cs")
		p.sarif = doc(`[{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"warning","message":{"text":"slow analyzer"}}]}]`)
		b, err := f.collect(t, 0, p)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Notifications) != 1 || !strings.Contains(b.Notifications[0], "slow analyzer") {
			t.Errorf("Notifications = %v", b.Notifications)
		}
	})
}

func TestStaleHasNoAllowance(t *testing.T) {
	f := newFx(t, "a.cs")
	p := f.good("k1", "a.cs")
	p.age = 1500 * 1000 * 1000 // 1.5s: written 0.5s before launch
	wantErr(t, f, "stale", p)
}

func TestCollectRejectsSymlinks(t *testing.T) {
	for _, rel := range []string{"sarif/k1.sarif", "manifest/k1.txt", "started/k1.txt", "sarif", "merged.sarif", "bundle.json"} {
		t.Run(rel, func(t *testing.T) {
			f := newFx(t, "a.cs")
			writeProj(t, f.out, f.start, f.good("k1", "a.cs"))
			target := filepath.Join(t.TempDir(), "elsewhere")
			p := abs(f.out, rel)
			output := rel == "merged.sarif" || rel == "bundle.json"
			if !output {
				if err := os.Rename(p, target); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, p); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if _, err := Collect(CollectOptions{Root: f.root, Out: f.out, Start: f.start, SDKAnalyzers: true}); err == nil {
				t.Fatal("accepted")
			}
			if output {
				if _, err := os.Lstat(target); err == nil {
					t.Error("wrote through the symlink")
				}
			}
		})
	}
	t.Run("source-escapes-root", func(t *testing.T) {
		f := newFx(t, "a.cs")
		outside := filepath.Join(t.TempDir(), "x.cs")
		put(t, outside, "x")
		if err := os.Symlink(outside, abs(f.root, "link.cs")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		wantErr(t, f, "link.cs", f.good("k1", "a.cs"))
	})
}

func TestCanonicalCaseOnWindowsRoots(t *testing.T) {
	inv := []string{"Sub/Program.cs"}
	win := newCanon(`C:\src\app`, inv)
	if got, ok := win.rel("file:///c:/SRC/APP/sub/program.CS"); !ok || got != "Sub/Program.cs" {
		t.Errorf("windows: %q %v", got, ok)
	}
	unc := newCanon(`\\server\share\app`, inv)
	if got, ok := unc.rel("file://SERVER/share/app/SUB/PROGRAM.cs"); !ok || got != "Sub/Program.cs" {
		t.Errorf("unc: %q %v", got, ok)
	}
	unix := newCanon("/src/app", inv)
	if got, ok := unix.rel("file:///src/app/sub/program.cs"); !ok || got != "sub/program.cs" {
		t.Errorf("unix must stay case sensitive: %q %v", got, ok)
	}
}

func TestRequiredRules(t *testing.T) {
	want := []string{"CA2100", "CA2119", "CA2153", "CA2300", "CA2362", "CA3061", "CA3075", "CA3076", "CA3077", "CA3147", "CA5350", "CA5405"}
	for i := 3001; i <= 3012; i++ {
		want = append(want, "CA"+itoa(i))
	}
	got := RequiredRules()
	for _, id := range want {
		if !slices.Contains(got, id) {
			t.Errorf("%s is not required", id)
		}
	}
	if len(got) != 94 {
		t.Errorf("%d required rules, want the 94 Security rules of the pinned set", len(got))
	}
}

func TestRequiredRulesMustBeEnabled(t *testing.T) {
	run := func(rules, overrides string) error {
		var doc struct{ Runs []map[string]any }
		body := `{"runs":[{"tool":{"driver":{"rules":` + rules + `}},"invocations":[{"executionSuccessful":true` + overrides + `}],"results":[]}]}`
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatal(err)
		}
		// The SDK exemption never covers a required rule.
		_, err := checkRun(doc.Runs[0], map[string]bool{"CA2100": true})
		return err
	}
	off := strings.Replace(ruleList(), `{"id":"CA2100"}`, `{"id":"CA2100","defaultConfiguration":{"enabled":false}}`, 1)
	missing := strings.Replace(ruleList(), `{"id":"CA2100"},`, "", 1)
	for name, rules := range map[string]string{"default-off": off, "not-loaded": missing} {
		if err := run(rules, ""); err == nil || !strings.Contains(err.Error(), "CA2100") {
			t.Errorf("%s: %v", name, err)
		}
	}
	on := `,"ruleConfigurationOverrides":[{"descriptor":{"id":"CA2100"},"configuration":{"level":"warning"}}]`
	none := strings.Replace(on, `"level":"warning"`, `"level":"none"`, 1)
	if err := run(ruleList(), none); err == nil || !strings.Contains(err.Error(), "CA2100") {
		t.Errorf("switched off: %v", err)
	}
	if err := run(off, on); err != nil {
		t.Errorf("enabled by override: %v", err)
	}
}

// A compiled file inside the root is either in the inventory or the project's
// own build output; anything else would have its results dropped unseen.
func TestCompiledFileOutsideInventory(t *testing.T) {
	outputs := func(f fx, intermediate, output string) []string {
		return []string{"baseintermediateoutputpath=" + abs(f.root, intermediate) + "/",
			"baseoutputpath=" + abs(f.root, output) + "/"}
	}
	for _, rel := range []string{"node_modules/x.cs", "obj/x.cs", "src/bin/x.cs", ".git/x.cs", ".gatelo/x.cs"} {
		t.Run("fails-"+rel, func(t *testing.T) {
			f := newFx(t, "src/a.cs", rel)
			p := f.good("k1", "src/a.cs", rel)
			p.project = abs(f.root, "src/app.csproj")
			p.extra = outputs(f, "src/obj", "src/obj")
			wantErr(t, f, rel, p)
		})
	}
	t.Run("build-output-allowed", func(t *testing.T) {
		f := newFx(t, "a.cs", "obj/Debug/x.g.cs", "bin/y.cs")
		p := f.good("k1", "a.cs", "obj/Debug/x.g.cs", "bin/y.cs")
		p.extra = outputs(f, "obj", "bin")
		if _, err := f.collect(t, 0, p); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no-output-paths-recorded", func(t *testing.T) {
		f := newFx(t, "a.cs", "obj/x.cs")
		wantErr(t, f, "obj/x.cs", f.good("k1", "a.cs", "obj/x.cs"))
	})
	// An output path that holds the project would excuse any of its folders.
	for name, out := range map[string]string{"project-dir": "src", "above-project": "."} {
		t.Run("output-is-"+name, func(t *testing.T) {
			f := newFx(t, "src/a.cs", "src/node_modules/x.cs")
			p := f.good("k1", "src/a.cs", "src/node_modules/x.cs")
			p.project = abs(f.root, "src/app.csproj")
			p.extra = outputs(f, out, out)
			wantErr(t, f, "src/node_modules/x.cs", p)
		})
	}
	t.Run("symlinked-directory", func(t *testing.T) {
		f := newFx(t, "a.cs", "bin/shared/x.cs")
		if err := os.Symlink(abs(f.root, "bin/shared"), abs(f.root, "linked")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		p := f.good("k1", "a.cs", "linked/x.cs")
		p.extra = outputs(f, "obj", "bin")
		wantErr(t, f, "linked/x.cs", p)
	})
}
