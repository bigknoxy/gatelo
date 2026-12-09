//go:build dotnet

package execcmd

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestDotnetBuildEndToEnd drives the real SDK: run with -tags dotnet and dotnet on PATH.
func TestDotnetBuildEndToEnd(t *testing.T) {
	dn, err := exec.LookPath("dotnet")
	if err != nil {
		t.Skip("dotnet not on PATH")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	copyTree(t, filepath.Join("testdata", "sample"), root)
	// CA5394 is off by default; only the injected globalconfig makes it report.
	weak := "namespace Lib;\npublic static class Weak { public static int Next() => new System.Random().Next(); }\n"
	if err := os.WriteFile(filepath.Join(root, "Lib", "Weak.cs"), []byte(weak), 0o600); err != nil {
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	code := Run(context.Background(), []string{"--root", root, "--", dn, "build", "Sample.sln"}, &so, &se)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, se.String())
	}
	out := filepath.Join(root, ".gatelo", "exec")
	merged, err := os.ReadFile(filepath.Join(out, "merged.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	// Two TFMs of Lib report the same CS0169; it must appear once.
	if n := strings.Count(string(merged), `"ruleId":"CS0169"`); n != 1 {
		t.Errorf("CS0169 results = %d, want 1 (deduplicated across TFMs)", n)
	}
	if !strings.Contains(string(merged), `"ruleId":"CA5394"`) {
		t.Error("default-off security rule CA5394 did not report")
	}
	bundle, _ := os.ReadFile(filepath.Join(out, "bundle.json"))
	for _, want := range []string{"App/Program.cs", "Lib/Class1.cs"} {
		if !strings.Contains(string(bundle), want) {
			t.Errorf("bundle lacks %s:\n%s", want, bundle)
		}
	}
	if strings.Contains(string(merged), "/obj/") {
		t.Error("generated obj files leaked into merged SARIF")
	}
}

// TestDotnetRerunWithTwaeUnderDotnetTest: a second run without clean is still
// fresh, a TreatWarningsAsErrors repo still completes, and "dotnet test" works.
func TestDotnetRerunWithTwaeUnderDotnetTest(t *testing.T) {
	dn, err := exec.LookPath("dotnet")
	if err != nil {
		t.Skip("dotnet not on PATH")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	copyTree(t, filepath.Join("testdata", "sample"), root)
	props := "<Project><PropertyGroup><Nullable>enable</Nullable><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>\n"
	if err := os.WriteFile(filepath.Join(root, "Directory.Build.props"), []byte(props), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"build", "test"} {
		// Evidence directories are never reused; the build output is, on purpose.
		if err := os.RemoveAll(filepath.Join(root, ".gatelo")); err != nil {
			t.Fatal(err)
		}
		var so, se bytes.Buffer
		if code := Run(context.Background(), []string{"--root", root, "--", dn, verb, "Sample.sln"}, &so, &se); code != 0 {
			t.Fatalf("dotnet %s: exit %d:\n%s\n%s", verb, code, so.String(), se.String())
		}
		merged, err := os.ReadFile(filepath.Join(root, ".gatelo", "exec", "merged.sarif"))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(merged), `"ruleId":"CS0169"`); n != 1 {
			t.Errorf("dotnet %s: CS0169 results = %d, want 1", verb, n)
		}
	}
}

// A repository that turns a pinned rule off, by any route, fails completeness.
func TestDotnetDisabledRuleFails(t *testing.T) {
	dn, err := exec.LookPath("dotnet")
	if err != nil {
		t.Skip("dotnet not on PATH")
	}
	cases := map[string]map[string]string{
		"editorconfig-bom": {".editorconfig": "\ufeffROOT = true\n[*.cs]\nDOTNET_Diagnostic.ca2211.Severity = None\n"},
		"warninglevel":     {"Directory.Build.props": "<Project><PropertyGroup><WarningLevel>0</WarningLevel></PropertyGroup></Project>\n"},
		"analysislevel":    {"Directory.Build.props": "<Project><PropertyGroup><AnalysisLevel>none</AnalysisLevel></PropertyGroup></Project>\n"},
		"ruleset": {
			"Directory.Build.props": "<Project><PropertyGroup><CodeAnalysisRuleSet>$(MSBuildThisFileDirectory)x.ruleset</CodeAnalysisRuleSet></PropertyGroup></Project>\n",
			"x.ruleset":             `<?xml version="1.0"?><RuleSet Name="x" ToolsVersion="15.0"><Rules AnalyzerId="Microsoft.CodeAnalysis.NetAnalyzers" RuleNamespace="Microsoft.CodeAnalysis.NetAnalyzers"><Rule Id="CA2211" Action="None" /></Rules></RuleSet>`,
		},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			copyTree(t, filepath.Join("testdata", "sample"), root)
			for f, body := range files {
				if err := os.WriteFile(filepath.Join(root, f), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var so, se bytes.Buffer
			if code := Run(context.Background(), []string{"--root", root, "--", dn, "build", "Sample.sln"}, &so, &se); code != 2 {
				t.Errorf("exit %d, want 2:\n%s", code, se.String())
			}
			t.Log(se.String()[max(0, len(se.String())-600):])
		})
	}
}

// A file the SDK compiles from a folder gatelo does not look in fails the run,
// while a repository using the artifacts output layout still completes.
func TestDotnetCompiledFilesAndOutputPaths(t *testing.T) {
	dn, err := exec.LookPath("dotnet")
	if err != nil {
		t.Skip("dotnet not on PATH")
	}
	const src = "namespace Lib;\npublic static class Hidden { }\n"
	put := func(t *testing.T, p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(t *testing.T, setup func(root string), want int, mention string) {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		copyTree(t, filepath.Join("testdata", "sample"), root)
		setup(root)
		var so, se bytes.Buffer
		code := Run(context.Background(), []string{"--root", root, "--", dn, "build", "Sample.sln"}, &so, &se)
		if code != want || !strings.Contains(se.String(), mention) {
			t.Errorf("exit %d, want %d mentioning %q:\n%s", code, want, mention, se.String())
		}
	}
	t.Run("node_modules", func(t *testing.T) {
		run(t, func(root string) { put(t, filepath.Join(root, "Lib", "node_modules", "Hidden.cs"), src) },
			2, "Lib/node_modules/Hidden.cs")
	})
	t.Run("symlinked-directory", func(t *testing.T) {
		run(t, func(root string) {
			put(t, filepath.Join(root, "bin", "shared", "Hidden.cs"), src)
			if err := os.Symlink(filepath.Join(root, "bin", "shared"), filepath.Join(root, "Lib", "linked")); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
		}, 2, "Lib/linked/Hidden.cs")
	})
	t.Run("artifacts-output", func(t *testing.T) {
		run(t, func(root string) {
			put(t, filepath.Join(root, "Directory.Build.props"),
				"<Project><PropertyGroup><UseArtifactsOutput>true</UseArtifactsOutput></PropertyGroup></Project>\n")
		}, 0, "")
	})
}
