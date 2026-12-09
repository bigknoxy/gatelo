package scancmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/execcmd"
)

const (
	fakeAnalyzer   = "/nuget/analyzers/dotnet/Microsoft.CodeAnalysis.NetAnalyzers.dll"
	fakeCSAnalyzer = "/nuget/analyzers/dotnet/cs/Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll"
)

// TestHelperBuild is the fake build for gatelo exec. It is not a test.
func TestHelperBuild(t *testing.T) {
	if os.Getenv("GATELO_TEST_HELPER") != "1" {
		return
	}
	out, root := os.Getenv("GateloOutDir"), os.Getenv("GATELO_TEST_ROOT")
	for _, d := range []string{"started", "manifest", "sarif"} {
		_ = os.MkdirAll(filepath.Join(out, d), 0o700)
	}
	sarifPath := filepath.Join(out, "sarif", "h1.sarif")
	res := ""
	if os.Getenv("GATELO_TEST_FINDING") == "1" {
		res = `{"ruleId":"CA2100","level":"warning","message":{"text":"sql"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.cs"},"region":{"startLine":1}}}]}`
		res = strings.Replace(res, `"a.cs"`, `"file://`+filepath.ToSlash(filepath.Join(root, "a.cs"))+`"`, 1)
	}
	var rules []string
	for _, id := range execcmd.RequiredRules() {
		rules = append(rules, `{"id":"`+id+`"}`)
	}
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"csc","rules":[` + strings.Join(rules, ",") + `]}},"invocations":[{"executionSuccessful":true}],"results":[` + res + `]}]}`
	proj := filepath.Join(root, "app.csproj")
	_ = os.WriteFile(filepath.Join(out, "started", "h1.txt"), []byte("project="+proj+"\ntfm=net10.0\n"), 0o600)
	_ = os.WriteFile(sarifPath, []byte(doc), 0o600)
	mani := "project=" + proj + "\ntfm=net10.0\nerrorlog=" + sarifPath + "\nrunanalyzers=true\nrunanalyzersduringbuild=true\nsdkversion=10.0.202\ncompile=" +
		filepath.Join(root, "a.cs") + "\nanalyzer=" + fakeAnalyzer + "\nanalyzer=" + fakeCSAnalyzer + "\n"
	src, _ := os.ReadFile(filepath.Join(root, "a.cs"))
	mani += fmt.Sprintf("hash=%X|%s\n", sha256.Sum256(src), filepath.Join(root, "a.cs"))
	_ = os.WriteFile(filepath.Join(out, "manifest", "h1.txt"), []byte(mani), 0o600)
	os.Exit(0)
}

func makeEvidence(t *testing.T, files []string, finding bool) string {
	t.Helper()
	root := t.TempDir()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	root = resolved
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(root, f), []byte("class A{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GATELO_TEST_HELPER", "1")
	t.Setenv("GATELO_TEST_ROOT", root)
	if finding {
		t.Setenv("GATELO_TEST_FINDING", "1")
	}
	var so, se bytes.Buffer
	code := execcmd.Run(context.Background(), []string{"--root", root, "--sdk-analyzers", "--", os.Args[0], "-test.run=^TestHelperBuild$"}, &so, &se)
	if code != 0 {
		t.Fatalf("exec exit %d: %s", code, se.String())
	}
	return root
}

func scanRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var so, se bytes.Buffer
	code := Run(args, &so, &se)
	return code, so.String(), se.String()
}

func TestScanExecResultsFullCoverage(t *testing.T) {
	root := makeEvidence(t, []string{"a.cs"}, true)
	code, so, se := scanRun(t, "--local", "--root", root, "--exec-results", filepath.Join(root, ".gatelo", "exec"))
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, so, se)
	}
	if !strings.Contains(so+se, "roslyn") || !strings.Contains(so+se, "CA2100") && !strings.Contains(se, "findings=1") {
		t.Errorf("roslyn finding not reported:\n%s\n%s", so, se)
	}
}

func TestScanExecAutoDiscovery(t *testing.T) {
	root := makeEvidence(t, []string{"a.cs"}, false)
	code, _, se := scanRun(t, "--local", "--root", root)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, se)
	}
	if !strings.Contains(se, "using gatelo exec evidence") {
		t.Errorf("no discovery notice:\n%s", se)
	}
}

func wantIncomplete(t *testing.T, root, reason string) {
	t.Helper()
	code, _, se := scanRun(t, "--local", "--root", root)
	if code != 2 || !strings.Contains(se, "analysis incomplete; the quality gate was not evaluated") || !strings.Contains(se, reason) {
		t.Errorf("exit %d, want 2 with %q:\n%s", code, reason, se)
	}
}

func TestScanExecPartialIsExit2(t *testing.T) {
	// orphan.cs is in no built project.
	wantIncomplete(t, makeEvidence(t, []string{"a.cs", "orphan.cs"}, false), "analysis partial")
}

func TestScanExecChangedSinceBuildIsExit2(t *testing.T) {
	for file, reason := range map[string]string{"late.cs": "new C# source", "a.cs": "changed since the build"} {
		root := makeEvidence(t, []string{"a.cs"}, false)
		if err := os.WriteFile(filepath.Join(root, file), []byte("class B{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantIncomplete(t, root, reason)
	}
}

func TestScanEngineRoslynNeedsEvidence(t *testing.T) {
	code, _, se := scanRun(t, "--local", "--root", t.TempDir(), "--engine", "roslyn")
	if code != 2 || !strings.Contains(se, "needs evidence") {
		t.Errorf("exit %d:\n%s", code, se)
	}
}

func TestScanExecMissingDir(t *testing.T) {
	code, _, _ := scanRun(t, "--local", "--root", t.TempDir(), "--exec-results", "nope")
	if code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
}
