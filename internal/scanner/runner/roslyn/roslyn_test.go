package roslyn

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatelo/internal/scanner/execcmd"
	"gatelo/internal/scanner/runner"
)

const goodSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"roslyn","rules":[{"id":"CA2100"}]}},` +
	`"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"CA2100","level":"warning",` +
	`"message":{"text":"sql"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.cs"},"region":{"startLine":3}}}]}]}]}`

func setup(t *testing.T, mut func(b *execcmd.Bundle)) (root, dir string) {
	t.Helper()
	root = t.TempDir()
	dir = t.TempDir()
	for _, f := range []string{"a.cs", "b.cs"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("//\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte(goodSARIF))
	sources, err := execcmd.HashSources(root, []string{"a.cs", "b.cs"})
	if err != nil {
		t.Fatal(err)
	}
	b := execcmd.Bundle{Version: execcmd.BundleVersion, SDKVersion: "10.0.202", AnalyzerVersion: "10.0.202", Projects: 1,
		Analysed: []string{"a.cs"}, Uncovered: []string{"b.cs"}, SuppressedCount: 2, Dropped: map[string]int{"related-outside-root": 1},
		Sources: sources, Configs: map[string]string{}, InjectionSHA256: execcmd.InjectionDigest(), Notifications: []string{"note-one"},
		SARIFSHA256: hex.EncodeToString(sum[:]), Network: "not blocked"}
	if mut != nil {
		mut(&b)
	}
	data, _ := json.Marshal(b)
	if err := os.WriteFile(filepath.Join(dir, "bundle.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "merged.sarif"), []byte(goodSARIF), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, dir
}

func ingest(root, dir string) runner.Result {
	return runner.Ingest(&Adapter{}, root, dir, filepath.Join(dir, "merged.sarif"), runner.Options{Version: "10.0.202"})
}

func TestIngestPartialCoverage(t *testing.T) {
	root, dir := setup(t, nil)
	res := ingest(root, dir)
	if res.Status != runner.StatusOK {
		t.Fatalf("status %s: %s", res.Status, res.Reason)
	}
	if len(res.Findings) != 1 || res.Findings[0].Location.Path != "a.cs" || res.Findings[0].EngineRuleID != "CA2100" {
		t.Errorf("findings = %+v", res.Findings)
	}
	if !res.Partial || len(res.Coverage.Skipped) != 1 || res.Coverage.Skipped[0].Path != "b.cs" || res.Coverage.Skipped[0].Reason != "not-in-built-project" {
		t.Errorf("coverage = %+v partial=%v", res.Coverage, res.Partial)
	}
	if !res.Coverage.Known || len(res.Coverage.Analysed) != 1 {
		t.Errorf("analysed = %+v", res.Coverage)
	}
	w := strings.Join(res.Warnings, "\n")
	if !strings.Contains(w, "2 suppressed") || !strings.Contains(w, "outside-root") || !strings.Contains(w, "note-one") {
		t.Errorf("warnings = %q", w)
	}
}

func TestIngestFull(t *testing.T) {
	root, dir := setup(t, func(b *execcmd.Bundle) {
		b.Analysed, b.Uncovered = []string{"a.cs", "b.cs"}, nil
		b.SuppressedCount = 0
		b.Dropped = nil
	})
	if res := ingest(root, dir); res.Status != runner.StatusOK || res.Partial {
		t.Errorf("res = %s %q partial=%v", res.Status, res.Reason, res.Partial)
	}
}

func TestIngestRejects(t *testing.T) {
	cases := map[string]func(root, dir string){
		"sarif-tampered": func(_, dir string) {
			_ = os.WriteFile(filepath.Join(dir, "merged.sarif"), []byte(strings.Replace(goodSARIF, "sql", "xxx", 1)), 0o600)
		},
		"no-bundle":   func(_, dir string) { _ = os.Remove(filepath.Join(dir, "bundle.json")) },
		"bad-bundle":  func(_, dir string) { _ = os.WriteFile(filepath.Join(dir, "bundle.json"), []byte("{"), 0o600) },
		"missing-cs":  func(root, _ string) { _ = os.Remove(filepath.Join(root, "a.cs")) },
		"new-cs-file": func(root, _ string) { _ = os.WriteFile(filepath.Join(root, "c.cs"), []byte("//"), 0o600) },
	}
	cases["source-changed"] = func(root, _ string) { _ = os.WriteFile(filepath.Join(root, "a.cs"), []byte("// edited\n"), 0o600) }
	cases["config-added"] = func(root, _ string) {
		_ = os.WriteFile(filepath.Join(root, ".editorconfig"), []byte("root=true\n"), 0o600)
	}
	cases["symlinked-bundle"] = func(_, dir string) { relink(filepath.Join(dir, "bundle.json")) }
	cases["symlinked-sarif"] = func(_, dir string) { relink(filepath.Join(dir, "merged.sarif")) }
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			root, dir := setup(t, nil)
			mut(root, dir)
			if res := ingest(root, dir); res.Status == runner.StatusOK {
				t.Fatal("accepted")
			}
		})
	}
}

func TestIngestRejectsBundleVersion(t *testing.T) {
	root, dir := setup(t, func(b *execcmd.Bundle) { b.Version = 99 })
	if res := ingest(root, dir); res.Status == runner.StatusOK {
		t.Fatal("unknown bundle version accepted")
	}
}

// relink moves path aside and puts a symlink to it in its place.
func relink(path string) {
	_ = os.Rename(path, path+".real")
	_ = os.Symlink(path+".real", path)
}

func TestIngestRejectsBundle(t *testing.T) {
	cases := map[string]func(b *execcmd.Bundle){
		"other-injection":   func(b *execcmd.Bundle) { b.InjectionSHA256 = "00" },
		"no-injection":      func(b *execcmd.Bundle) { b.InjectionSHA256 = "" },
		"no-sources":        func(b *execcmd.Bundle) { b.Sources = nil },
		"invented-coverage": func(b *execcmd.Bundle) { b.Analysed = []string{"a.cs", "z.cs"} },
		"dropped-coverage":  func(b *execcmd.Bundle) { b.Uncovered = nil },
		"config-gone":       func(b *execcmd.Bundle) { b.Configs = map[string]string{".editorconfig": "00"} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			root, dir := setup(t, mut)
			if res := ingest(root, dir); res.Status == runner.StatusOK {
				t.Fatal("accepted")
			}
		})
	}
}

func TestIngestRejectsSymlinkedEvidenceDir(t *testing.T) {
	for _, linked := range []string{".gatelo", ".gatelo/exec"} {
		t.Run(linked, func(t *testing.T) {
			root, dir := setup(t, nil)
			inRoot := filepath.Join(root, ".gatelo", "exec")
			target := dir
			if linked == ".gatelo" {
				target = t.TempDir()
				if err := os.Rename(dir, filepath.Join(target, "exec")); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(filepath.Dir(inRoot), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(linked))); err != nil {
				t.Skip("symlinks unavailable")
			}
			if res := ingest(root, inRoot); res.Status == runner.StatusOK {
				t.Fatal("accepted")
			}
		})
	}
}

// The bundle is read once: the verdict and the coverage come from the same bytes.
func TestAdapterReadsBundleOnce(t *testing.T) {
	root, dir := setup(t, nil)
	a := &Adapter{}
	if err := a.VerifySARIF(dir, []byte(goodSARIF)); err != nil {
		t.Fatal(err)
	}
	if err := a.VerifySARIF(dir, []byte(goodSARIF+" ")); err == nil {
		t.Error("other SARIF bytes accepted")
	}
	if err := os.Remove(filepath.Join(dir, "bundle.json")); err != nil {
		t.Fatal(err)
	}
	cov, err := a.Coverage(runner.Validation{Root: root, Dir: dir})
	if err != nil || len(cov.Analysed) != 1 {
		t.Errorf("coverage = %+v, %v", cov, err)
	}
}
