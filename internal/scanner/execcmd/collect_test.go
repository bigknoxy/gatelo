package execcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fileURI(p string) string { return "file://" + filepath.ToSlash(p) }

type fx struct {
	root, out string
	start     time.Time
}

func newFx(t *testing.T, files ...string) fx {
	t.Helper()
	root := tree(t, files...)
	r, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	return fx{root: r, out: filepath.Join(t.TempDir(), "exec"), start: time.Now().Add(-time.Minute)}
}

func (f fx) good(key string, compile ...string) proj {
	var abs_ []string
	for _, c := range compile {
		abs_ = append(abs_, abs(f.root, c))
	}
	return proj{key: key, project: abs(f.root, "app.csproj"), tfm: "net10.0", compile: abs_, analyzer: []string{netAnalyzer, csAnalyzer}}
}

func (f fx) collect(t *testing.T, build int, ps ...proj) (*Bundle, error) {
	t.Helper()
	for _, p := range ps {
		writeProj(t, f.out, f.start, p)
	}
	if len(ps) == 0 {
		_ = os.MkdirAll(f.out, 0o700)
	}
	return Collect(CollectOptions{Root: f.root, Out: f.out, Start: f.start, BuildExit: build, SDKAnalyzers: true, AnalyzerVersion: "10.0.202"})
}

func TestCollectHappy(t *testing.T) {
	f := newFx(t, "a.cs", "sub/b.cs")
	p := f.good("k1", "a.cs", "sub/b.cs")
	p.sarif = sarifDoc(result(fileURI(abs(f.root, "a.cs")), 3, ""))
	b, err := f.collect(t, 0, p)
	if err != nil {
		t.Fatal(err)
	}
	if b.Projects != 1 || len(b.Uncovered) != 0 || len(b.Analysed) != 2 {
		t.Errorf("bundle = %+v", b)
	}
	data, err := os.ReadFile(filepath.Join(f.out, "merged.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if b.SARIFSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("sha mismatch: %s", b.SARIFSHA256)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("merged = %s", data)
	}
	if got := doc.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "a.cs" {
		t.Errorf("uri = %q, want a.cs", got)
	}
	bj, err := os.ReadFile(filepath.Join(f.out, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	var back Bundle
	if err := json.Unmarshal(bj, &back); err != nil || back.SARIFSHA256 != b.SARIFSHA256 || back.Network != "not blocked" {
		t.Errorf("bundle.json = %s (%v)", bj, err)
	}
}

func TestCollectFailsOnNonZeroBuild(t *testing.T) {
	f := newFx(t, "a.cs")
	if _, err := f.collect(t, 1, f.good("k1", "a.cs")); err == nil {
		t.Fatal("non-zero build accepted")
	}
}

func TestEmptyBuildFails(t *testing.T) {
	f := newFx(t, "a.cs")
	if _, err := f.collect(t, 0); err == nil {
		t.Fatal("build with no compiled project accepted")
	}
}

func TestCollectFailClosed(t *testing.T) {
	cases := map[string]func(p *proj){
		"started-without-manifest": func(p *proj) { p.noMani = true },
		"started-without-sarif":    func(p *proj) { p.noSARIF = true },
		"stale-sarif":              func(p *proj) { p.age = time.Hour },
		"invalid-sarif":            func(p *proj) { p.sarif = "{not json" },
		"two-runs": func(p *proj) {
			p.sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a"}},"invocations":[{"executionSuccessful":true}]},{"tool":{"driver":{"name":"b"}}}]}`
		},
		"execution-failed": func(p *proj) {
			p.sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a"}},"invocations":[{"executionSuccessful":false}]}]}`
		},
		"runanalyzers-false":       func(p *proj) { p.extra = []string{"runanalyzers=false"} },
		"runanalyzersduring-false": func(p *proj) { p.extra = []string{"runanalyzersduringbuild=False"} },
		"no-netanalyzers":          func(p *proj) { p.analyzer = []string{"/other/Foo.Analyzers.dll"} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, "a.cs")
			p := f.good("k1", "a.cs")
			mut(&p)
			if _, err := f.collect(t, 0, p); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestCollectUncoveredFiles(t *testing.T) {
	f := newFx(t, "a.cs", "b.cs", "obj/x.cs", "bin/y.cs", "sub/obj/z.cs")
	b, err := f.collect(t, 0, f.good("k1", "a.cs"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Uncovered) != 1 || b.Uncovered[0] != "b.cs" {
		t.Errorf("uncovered = %v, want [b.cs]", b.Uncovered)
	}
	if len(b.Analysed) != 1 || b.Analysed[0] != "a.cs" {
		t.Errorf("analysed = %v", b.Analysed)
	}
}

func TestCollectMergesTFMs(t *testing.T) {
	f := newFx(t, "a.cs")
	r := result(fileURI(abs(f.root, "a.cs")), 3, "")
	p1, p2 := f.good("k1", "a.cs"), f.good("k2", "a.cs")
	p2.tfm = "net8.0"
	p1.sarif, p2.sarif = sarifDoc(r), sarifDoc(r)
	if _, err := f.collect(t, 0, p1, p2); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(f.out, "merged.sarif"))
	if n := strings.Count(string(data), `"ruleId":"CA2100"`); n != 1 {
		t.Errorf("duplicate result across TFMs kept %d times:\n%s", n, data)
	}
	if n := strings.Count(string(data), `"id":"CA2100"`); n != 1 {
		t.Errorf("rule listed %d times", n)
	}
}

func TestSuppressedResultsKept(t *testing.T) {
	f := newFx(t, "a.cs")
	p := f.good("k1", "a.cs")
	p.sarif = sarifDoc(result(fileURI(abs(f.root, "a.cs")), 3, `"suppressions":[{"kind":"inSource"}]`))
	b, err := f.collect(t, 0, p)
	if err != nil {
		t.Fatal(err)
	}
	if b.SuppressedCount != 1 {
		t.Errorf("SuppressedCount = %d", b.SuppressedCount)
	}
	data, _ := os.ReadFile(filepath.Join(f.out, "merged.sarif"))
	if !strings.Contains(string(data), `"suppressions"`) {
		t.Errorf("suppression dropped:\n%s", data)
	}
}

func TestURIToRelative(t *testing.T) {
	cases := []struct {
		name, uri, root, want string
		ok                    bool
	}{
		{"unix", "file:///src/app/a.cs", "/src/app", "a.cs", true},
		{"nested", "file:///src/app/sub/a.cs", "/src/app", "sub/a.cs", true},
		{"windows", "file:///C:/src/app/a.cs", `C:\src\app`, "a.cs", true},
		{"windows-drive-case", "file:///c:/src/app/a.cs", `C:\src\app`, "a.cs", true},
		{"spaces", "file:///src/my%20app/a.cs", "/src/my app", "a.cs", true},
		{"plain-path", "/src/app/a.cs", "/src/app", "a.cs", true},
		{"outside", "file:///src/other/a.cs", "/src/app", "", false},
		{"prefix-sibling", "file:///src/application/a.cs", "/src/app", "", false},
		{"dotdot", "file:///src/app/../x/a.cs", "/src/app", "", false},
		{"relative-already", "a.cs", "/src/app", "a.cs", true},
		{"unc-uri", "file://server/share/app/a.cs", `\\server\share\app`, "a.cs", true},
		{"unc-four-slash", "file:////server/share/app/a.cs", `\\server\share\app`, "a.cs", true},
		{"unc-plain", `\\Server\Share\app\a.cs`, `\\server\share\app`, "a.cs", true},
		{"unc-other-server", "file://evil/share/app/a.cs", `\\server\share\app`, "", false},
		{"unc-not-relative", "file://server/share/app/a.cs", "/src/app", "", false},
		{"localhost", "file://localhost/src/app/a.cs", "/src/app", "a.cs", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := uriToRel(c.uri, c.root)
			if ok != c.ok || got != c.want {
				t.Errorf("uriToRel(%q,%q) = %q,%v want %q,%v", c.uri, c.root, got, ok, c.want, c.ok)
			}
		})
	}
}

func TestParseManifest(t *testing.T) {
	m, err := parseManifest("project=/p/a.csproj\ntfm=net10.0\ncompile=/p/a.cs\ncompile=/p/b.cs\nrunanalyzers=true\nrunanalyzers=false\nnowarn=1701|1702\n\nanalyzer=/x.dll\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Compile) != 2 || len(m.Analyzer) != 1 || m.TFM != "net10.0" || m.RunAnalyzers != "false" {
		t.Errorf("manifest = %+v", m)
	}
	if len(m.NoWarn) != 2 {
		t.Errorf("nowarn = %v", m.NoWarn)
	}
	if _, err := parseManifest("garbage line\n"); err == nil {
		t.Error("line without = accepted")
	}
}
