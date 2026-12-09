package execcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// proj describes one fake project x TFM as MSBuild would have recorded it.
type proj struct {
	key      string
	project  string
	tfm      string
	compile  []string
	analyzer []string
	extra    []string // more manifest lines
	sarif    string   // "" means the default one-run SARIF
	noSARIF  bool
	noMani   bool
	age      time.Duration // SARIF mtime is start-age
}

const (
	netAnalyzer = "/nuget/analyzers/dotnet/Microsoft.CodeAnalysis.NetAnalyzers.dll"
	csAnalyzer  = "/nuget/analyzers/dotnet/cs/Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll"
)

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ruleList is the descriptor list of a compile that loaded every required rule.
func ruleList() string {
	var out []string
	for _, id := range RequiredRules() {
		out = append(out, `{"id":"`+id+`"}`)
	}
	return "[" + strings.Join(out, ",") + "]"
}

func sarifDoc(results string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"csc","rules":` + ruleList() + `}},` +
		`"invocations":[{"executionSuccessful":true}],"results":[` + results + `]}]}`
}

func result(uri string, line int, extra string) string {
	r := `{"ruleId":"CA2100","level":"warning","message":{"text":"sql"},"locations":[{"physicalLocation":` +
		`{"artifactLocation":{"uri":"` + uri + `"},"region":{"startLine":` + itoa(line) + `}}}]`
	if extra != "" {
		r += "," + extra
	}
	return r + "}"
}

func itoa(n int) string {
	s := ""
	if n == 0 {
		return "0"
	}
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

// writeProj writes the started marker, manifest and SARIF of p under out.
func writeProj(t *testing.T, out string, start time.Time, p proj) {
	t.Helper()
	for _, d := range []string{"started", "manifest", "sarif"} {
		if err := os.MkdirAll(filepath.Join(out, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(out, "started", p.key+".txt"), "project="+p.project+"\ntfm="+p.tfm+"\n")
	sarifPath := filepath.Join(out, "sarif", p.key+".sarif")
	if !p.noMani {
		lines := []string{"project=" + p.project, "tfm=" + p.tfm, "errorlog=" + sarifPath,
			"runanalyzers=true", "runanalyzersduringbuild=true", "analysislevel=latest", "sdkversion=10.0.202",
			"nowarn=1701|1702", "repo-nowarn=CS8618"}
		for _, c := range p.compile {
			lines = append(lines, "compile="+c)
			if data, err := os.ReadFile(c); err == nil {
				lines = append(lines, "hash="+strings.ToUpper(shaHex(data))+"|"+c)
			}
		}
		for _, a := range p.analyzer {
			lines = append(lines, "analyzer="+a)
		}
		lines = append(lines, p.extra...)
		write(filepath.Join(out, "manifest", p.key+".txt"), strings.Join(lines, "\n")+"\n")
	}
	if !p.noSARIF {
		body := p.sarif
		if body == "" {
			body = sarifDoc("")
		}
		write(sarifPath, body)
		mt := start.Add(time.Second - p.age)
		if err := os.Chtimes(sarifPath, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
}

// tree makes a root with the given files (relative paths).
func tree(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("// "+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func abs(root string, rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }
