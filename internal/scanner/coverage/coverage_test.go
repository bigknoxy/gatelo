package coverage

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gatelo/internal/scanner/model"
)

const fakeRoot = "/repo/root"

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseFixture(t *testing.T, name string, f Format, opt Options) (*Report, error) {
	t.Helper()
	return Parse(strings.NewReader(string(readFixture(t, name))), f, opt)
}

func mustParseFixture(t *testing.T, name string, f Format, opt Options) *Report {
	t.Helper()
	r, err := parseFixture(t, name, f, opt)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

type wantFile struct {
	lines    map[int]int
	branches map[int]model.BranchCount
}

func checkCoverage(t *testing.T, got model.Coverage, want map[string]wantFile) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("files: got %d %v, want %d", len(got), keys(got), len(want))
	}
	for p, w := range want {
		fc := got[p]
		if fc == nil {
			t.Errorf("missing file %q (have %v)", p, keys(got))
			continue
		}
		if fc.Path != p {
			t.Errorf("%s: Path = %q", p, fc.Path)
		}
		if !reflect.DeepEqual(fc.Lines, w.lines) {
			t.Errorf("%s lines: got %v, want %v", p, fc.Lines, w.lines)
		}
		wb := w.branches
		if len(wb) == 0 {
			wb = nil
		}
		gb := fc.Branches
		if len(gb) == 0 {
			gb = nil
		}
		if !reflect.DeepEqual(gb, wb) {
			t.Errorf("%s branches: got %v, want %v", p, gb, wb)
		}
	}
}

func keys(c model.Coverage) []string {
	var k []string
	for p := range c {
		k = append(k, p)
	}
	return k
}

func TestLCOV(t *testing.T) {
	opt := Options{Root: fakeRoot}
	tests := []struct {
		name    string
		fixture string
		want    map[string]wantFile
		skipped []string
	}{
		{"basic", "lcov_basic.info", map[string]wantFile{
			"src/app.c": {
				lines:    map[int]int{3: 2, 4: 0, 5: 7},
				branches: map[int]model.BranchCount{4: {Total: 2, Covered: 1}, 5: {Total: 1, Covered: 0}},
			},
			"src/util.c": {lines: map[int]int{1: 1}},
		}, []string{}},
		{"crlf", "lcov_crlf.info", map[string]wantFile{
			"win/a.c": {lines: map[int]int{1: 3, 2: 0}, branches: map[int]model.BranchCount{2: {Total: 1, Covered: 1}}},
		}, []string{}},
		{"duplicate records merge", "lcov_dup.info", map[string]wantFile{
			"src/app.c": {lines: map[int]int{1: 3, 2: 4}, branches: map[int]model.BranchCount{2: {Total: 3, Covered: 2}}},
		}, []string{}},
		{"paths", "lcov_paths.info", map[string]wantFile{
			"src/win.c": {lines: map[int]int{1: 1}},
			"b/ok.c":    {lines: map[int]int{2: 1}},
		}, []string{"", "../../etc/passwd", "/definitely/not/in/the/repo/x.c", `C:\other\x.c`, "a/../../escape.c"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := mustParseFixture(t, tc.fixture, FormatLCOV, opt)
			checkCoverage(t, r.Coverage, tc.want)
			if !reflect.DeepEqual(r.Skipped, tc.skipped) {
				t.Errorf("skipped = %q, want %q", r.Skipped, tc.skipped)
			}
		})
	}
}

func TestLCOVErrors(t *testing.T) {
	opt := Options{Root: fakeRoot}
	tests := []struct {
		name, fixture, in, wantSub string
	}{
		{"non-numeric", "lcov_bad_da_text.info", "", "lcov: line 3:"},
		{"negative", "lcov_bad_da_negative.info", "", "lcov: line 4:"},
		{"short DA", "", "SF:a.c\nDA:5\n", "lcov: line 2:"},
		{"bad line number", "", "SF:a.c\nDA:x,1\n", "lcov: line 2:"},
		{"bad BRDA", "", "SF:a.c\nBRDA:1,0,0\n", "lcov: line 2:"},
		{"bad BRDA line", "", "SF:a.c\nBRDA:q,0,0,1\n", "lcov: line 2:"},
		{"bad BRDA taken", "", "SF:a.c\nBRDA:1,0,0,zz\n", "lcov: line 2:"},
		{"error in skipped file", "", "SF:/nope/a.c\nDA:1,-1\n", "lcov: line 2:"},
		{"line too long", "", "SF:" + strings.Repeat("a", 2<<20) + "\n", "lcov: line 1: line too long"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			if tc.fixture != "" {
				in = string(readFixture(t, tc.fixture))
			}
			_, err := Parse(strings.NewReader(in), FormatLCOV, opt)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantSub)
			}
		})
	}
}

func TestLCOVMisc(t *testing.T) {
	in := "\xef\xbb\xbfTN:\nSF:a.c\nDA:1,99999999999999999999\nDA:1,5\nDA:3000000000,1\nDA:2,1\nBRDA:0,0,0,1\nBRDA:2,0,0,-\nend_of_record\nDA:9,9\nSF:b.c\nDA:1,1\n"
	r, err := Parse(strings.NewReader(in), FormatLCOV, Options{Root: fakeRoot})
	if err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, r.Coverage, map[string]wantFile{
		"a.c": {lines: map[int]int{1: maxHits, 2: 1}, branches: map[int]model.BranchCount{2: {Total: 1}}},
		"b.c": {lines: map[int]int{1: 1}}, // record without end_of_record is still flushed
	})
}

func TestGoCover(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		opt     Options
		want    map[string]wantFile
		skipped []string
	}{
		{"basic", "gocover.out", Options{Root: fakeRoot, GoModule: "example.com/app"}, map[string]wantFile{
			"main.go":     {lines: map[int]int{3: 1, 4: 1, 5: 1, 6: 0, 7: 0}},
			"sub/util.go": {lines: map[int]int{10: 3, 11: 3, 12: 3}},
		}, []string{"example.com/app/../../escape.go", "other.org/lib/x.go"}},
		{"module dir", "gocover.out", Options{Root: fakeRoot, GoModule: "example.com/app", GoModDir: "svc/api"}, map[string]wantFile{
			"svc/api/main.go":     {lines: map[int]int{3: 1, 4: 1, 5: 1, 6: 0, 7: 0}},
			"svc/api/sub/util.go": {lines: map[int]int{10: 3, 11: 3, 12: 3}},
		}, []string{"example.com/app/../../escape.go", "other.org/lib/x.go"}},
		{"no module uses names as paths", "gocover.out", Options{Root: fakeRoot}, map[string]wantFile{
			"example.com/app/main.go":     {lines: map[int]int{3: 1, 4: 1, 5: 1, 6: 0, 7: 0}},
			"example.com/app/sub/util.go": {lines: map[int]int{10: 3, 11: 3, 12: 3}},
			"other.org/lib/x.go":          {lines: map[int]int{1: 1, 2: 1}},
			"escape.go":                   {lines: map[int]int{1: 1, 2: 1}}, // ".." cleaned lexically, still inside Root
		}, []string{}},
		{"concatenated profiles", "gocover_multi.out", Options{Root: fakeRoot, GoModule: "example.com/app"}, map[string]wantFile{
			"main.go": {lines: map[int]int{3: 5, 4: 5, 6: 0}},
		}, []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := mustParseFixture(t, tc.fixture, FormatGoCover, tc.opt)
			checkCoverage(t, r.Coverage, tc.want)
			if !reflect.DeepEqual(r.Skipped, tc.skipped) {
				t.Errorf("skipped = %q, want %q", r.Skipped, tc.skipped)
			}
		})
	}
}

func TestGoCoverMisc(t *testing.T) {
	// BOM, blank lines, a module-boundary look-alike and a backslash name.
	in := "\xef\xbb\xbfmode: atomic\n\nexample.com/application/x.go:1.1,1.5 1 1\r\nexample.com/app\\w.go:2.1,2.5 1 1\nexample.com/app/z.go:0.1,2.5 1 1\n"
	r, err := Parse(strings.NewReader(in), FormatGoCover, Options{Root: fakeRoot, GoModule: "example.com/app"})
	if err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, r.Coverage, map[string]wantFile{
		"w.go": {lines: map[int]int{2: 1}},
		"z.go": {lines: map[int]int{1: 1, 2: 1}},
	})
	if !reflect.DeepEqual(r.Skipped, []string{"example.com/application/x.go"}) {
		t.Errorf("skipped = %q", r.Skipped)
	}
}

func TestGoCoverErrors(t *testing.T) {
	opt := Options{Root: fakeRoot, GoModule: "m"}
	tests := []struct{ name, in, wantSub string }{
		{"empty", "", "gocover: no"},
		{"no mode first", "m/a.go:1.1,2.2 1 1\n", "gocover: line 1:"},
		{"bad mode", "mode: weird\n", "gocover: line 1: unknown mode"},
		{"no colon", "mode: set\nnonsense\n", "gocover: line 2:"},
		{"field count", "mode: set\nm/a.go:1.1,2.2 1\n", "gocover: line 2:"},
		{"no comma", "mode: set\nm/a.go:1.1 1 1\n", "gocover: line 2:"},
		{"bad start", "mode: set\nm/a.go:x.1,2.2 1 1\n", "gocover: line 2:"},
		{"no dot", "mode: set\nm/a.go:1,2 1 1\n", "gocover: line 2:"},
		{"bad col", "mode: set\nm/a.go:1.x,2.2 1 1\n", "gocover: line 2:"},
		{"bad end", "mode: set\nm/a.go:1.1,y.2 1 1\n", "gocover: line 2:"},
		{"end before start", "mode: set\nm/a.go:5.1,2.2 1 1\n", "gocover: line 2:"},
		{"huge span", "mode: set\nm/a.go:1.1,9000000.2 1 1\n", "gocover: line 2:"},
		{"bad stmts", "mode: set\nm/a.go:1.1,2.2 -1 1\n", "gocover: line 2:"},
		{"bad count", "mode: set\nm/a.go:1.1,2.2 1 two\n", "gocover: line 2:"},
		{"line too long", "mode: set\n" + strings.Repeat("a", 2<<20) + "\n", "gocover: line 2: line too long"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.in), FormatGoCover, opt)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantSub)
			}
		})
	}
}

func testdataRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestCobertura(t *testing.T) {
	r := mustParseFixture(t, "cobertura.xml", FormatCobertura, Options{Root: testdataRoot(t)})
	checkCoverage(t, r.Coverage, map[string]wantFile{
		// first <source> that holds the file wins (srcs/a, not srcs/b); lines
		// of the same file in two classes are summed and the nested method
		// lines are not counted twice; line 0 is ignored.
		"srcs/a/y.py": {
			lines:    map[int]int{1: 3, 2: 0},
			branches: map[int]model.BranchCount{2: {Total: 4, Covered: 4}},
		},
		"srcs/b/pkg/x.py": {lines: map[int]int{7: 1}},
		"rootfile.py":     {lines: map[int]int{1: 1}}, // found relative to Root
		"ghost.py":        {lines: map[int]int{1: 0}}, // does not exist: Root-relative anyway
	})
	if want := []string{"../../evil.py", "/opt/elsewhere/abs.py"}; !reflect.DeepEqual(r.Skipped, want) {
		t.Errorf("skipped = %q, want %q", r.Skipped, want)
	}
}

func TestCoberturaAbsoluteInsideRoot(t *testing.T) {
	root := testdataRoot(t)
	in := `<coverage><sources><source>` + root + `/srcs/b</source></sources><packages><package><classes>
<class filename="` + root + `/rootfile.py"><lines><line number="2" hits="1"/></lines></class>
<class filename="pkg/x.py"><lines><line number="3" hits="1"/></lines></class>
</classes></package></packages></coverage>`
	r, err := Parse(strings.NewReader(in), FormatCobertura, Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, r.Coverage, map[string]wantFile{
		"rootfile.py":     {lines: map[int]int{2: 1}},
		"srcs/b/pkg/x.py": {lines: map[int]int{3: 1}},
	})
}

func TestCoberturaErrors(t *testing.T) {
	opt := Options{Root: fakeRoot}
	wrap := func(line string) string {
		return "<coverage>\n<packages><package><classes>\n<class filename=\"a.py\"><lines>\n" + line + "\n</lines></class></classes></package></packages></coverage>"
	}
	tests := []struct{ name, in, wantSub string }{
		{"bad number", wrap(`<line number="x" hits="1"/>`), "cobertura: line 4:"},
		{"missing hits", wrap(`<line number="1"/>`), "cobertura: line 4:"},
		{"bad hits", wrap(`<line number="1" hits="-2"/>`), "cobertura: line 4:"},
		{"bad condition", wrap(`<line number="1" hits="1" branch="true" condition-coverage="lots"/>`), "cobertura: line 4:"},
		{"bad condition parts", wrap(`<line number="1" hits="1" branch="true" condition-coverage="1% (a/b)"/>`), "cobertura: line 4:"},
		{"bad condition no slash", wrap(`<line number="1" hits="1" branch="true" condition-coverage="1% (3)"/>`), "cobertura: line 4:"},
		{"bad condition total", wrap(`<line number="1" hits="1" branch="true" condition-coverage="1% (3/b)"/>`), "cobertura: line 4:"},
		{"truncated", "<coverage>\n<packages>", "cobertura: line 2:"},
		{"wrong root", "<other/>", "cobertura: line 1: root element"},
		{"empty", "", "cobertura: line 1: no <coverage>"},
		{"not xml", "just text", "cobertura:"},
		{"too deep", strings.Repeat("<coverage>", 600), "nested deeper"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.in), FormatCobertura, opt)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantSub)
			}
		})
	}
}

func TestCoberturaCharsetAndBranchAttr(t *testing.T) {
	in := `<?xml version="1.0" encoding="ISO-8859-1"?><coverage><packages><package><classes>
<class filename="a.py"><lines>
<line number="1" hits="1" branch="false" condition-coverage="50% (1/2)"/>
<line number="2" hits="1" branch="true"/>
<line number="3" hits="1" branch="True" condition-coverage="80% (9/4)"/>
</lines></class></classes></package></packages></coverage>`
	r, err := Parse(strings.NewReader(in), FormatCobertura, Options{Root: fakeRoot})
	if err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, r.Coverage, map[string]wantFile{
		"a.py": {lines: map[int]int{1: 1, 2: 1, 3: 1}, branches: map[int]model.BranchCount{3: {Total: 4, Covered: 4}}},
	})
}

func TestOpenCover(t *testing.T) {
	r := mustParseFixture(t, "opencover.xml", FormatOpenCover, Options{Root: fakeRoot})
	checkCoverage(t, r.Coverage, map[string]wantFile{
		// Module 1: line 11 has points with vc 3 and 0 (max 3), el missing
		// means sl, fileid falls back to the method's FileRef, sl=0 is
		// ignored. Module 2 is merged in: hits summed, branches max.
		"src/App.cs": {
			lines:    map[int]int{10: 7, 11: 3, 12: 3, 20: 1},
			branches: map[int]model.BranchCount{11: {Total: 2, Covered: 1}, 20: {Total: 1, Covered: 0}},
		},
	})
	if want := []string{"/outside/repo/Other.cs"}; !reflect.DeepEqual(r.Skipped, want) {
		t.Errorf("skipped = %q, want %q", r.Skipped, want)
	}
}

func TestOpenCoverMisc(t *testing.T) {
	// No <Module> wrapper end: points are flushed at EOF. el < sl is clamped
	// to sl. A point with an unknown file id is dropped.
	in := `<CoverageSession><Modules><Module><Files><File uid="7" fullPath="a.cs"/><File fullPath="b.cs"/><File uid="8"/></Files>
<Classes><Class><Methods><Method><FileRef uid="7"/><SequencePoints>
<SequencePoint vc="1" sl="5" el="2"/>
<SequencePoint vc="1" sl="6" fileid="99"/>
<BranchPoint vc="1" sl="0"/>
</SequencePoints></Method></Methods></Class></Classes></Module></Modules></CoverageSession>`
	r, err := Parse(strings.NewReader(in), FormatOpenCover, Options{Root: fakeRoot})
	if err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, r.Coverage, map[string]wantFile{"a.cs": {lines: map[int]int{5: 1}}})
}

func TestOpenCoverErrors(t *testing.T) {
	opt := Options{Root: fakeRoot}
	wrap := func(p string) string {
		return "<CoverageSession>\n<Modules><Module><Files><File uid=\"1\" fullPath=\"a.cs\"/></Files>\n<Classes><Class><Methods><Method><FileRef uid=\"1\"/>\n" + p + "\n</Method></Methods></Class></Classes></Module></Modules></CoverageSession>"
	}
	tests := []struct{ name, in, wantSub string }{
		{"missing vc", wrap(`<SequencePoint sl="1"/>`), "opencover: line 4:"},
		{"bad vc", wrap(`<SequencePoint vc="x" sl="1"/>`), "opencover: line 4:"},
		{"missing sl", wrap(`<SequencePoint vc="1"/>`), "opencover: line 4:"},
		{"bad sl", wrap(`<BranchPoint vc="1" sl="q"/>`), "opencover: line 4:"},
		{"bad el", wrap(`<SequencePoint vc="1" sl="1" el="z"/>`), "opencover: line 4:"},
		{"huge span", wrap(`<SequencePoint vc="1" sl="1" el="9000000"/>`), "spans more than"},
		{"wrong root", "<coverage/>", "opencover: line 1: root element"},
		{"empty", "", "no <CoverageSession>"},
		{"truncated", "<CoverageSession><Modules>", "opencover: line 1:"},
		{"too deep", strings.Repeat("<CoverageSession>", 600), "nested deeper"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.in), FormatOpenCover, opt)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantSub)
			}
		})
	}
}

// TestXMLEntityBomb documents why a DOCTYPE entity bomb is harmless:
// encoding/xml never expands internal entities, so a reference to one is a
// syntax error, and when no reference is made the declarations are inert.
func TestXMLEntityBomb(t *testing.T) {
	start := time.Now()
	_, err := parseFixture(t, "bomb.xml", FormatCobertura, Options{Root: fakeRoot})
	if err == nil || !strings.Contains(err.Error(), "cobertura: line") {
		t.Fatalf("bomb with reference: err = %v, want a syntax error", err)
	}
	r := mustParseFixture(t, "bomb_unused.xml", FormatCobertura, Options{Root: fakeRoot})
	checkCoverage(t, r.Coverage, map[string]wantFile{"safe.py": {lines: map[int]int{1: 1}}})
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("entity bomb handling took %v", d)
	}
}

func TestMaxBytes(t *testing.T) {
	inputs := map[Format]string{
		FormatLCOV:      string(readFixture(t, "lcov_basic.info")),
		FormatGoCover:   string(readFixture(t, "gocover.out")),
		FormatCobertura: string(readFixture(t, "cobertura.xml")),
		FormatOpenCover: string(readFixture(t, "opencover.xml")),
	}
	for f, in := range inputs {
		t.Run(string(f), func(t *testing.T) {
			opt := Options{Root: fakeRoot, GoModule: "example.com/app"}
			opt.MaxBytes = int64(len(in))
			if _, err := Parse(strings.NewReader(in), f, opt); err != nil {
				t.Fatalf("exact limit: %v", err)
			}
			opt.MaxBytes = int64(len(in)) - 1
			_, err := Parse(strings.NewReader(in), f, opt)
			if err == nil || !strings.Contains(err.Error(), string(f)+": report is larger than") {
				t.Fatalf("over limit: err = %v", err)
			}
		})
	}
}

func TestParseOptionErrors(t *testing.T) {
	if _, err := Parse(strings.NewReader(""), FormatLCOV, Options{}); err == nil {
		t.Error("empty Root accepted")
	}
	if _, err := Parse(strings.NewReader(""), Format("nope"), Options{Root: fakeRoot}); err == nil || !strings.Contains(err.Error(), "unknown format") {
		t.Errorf("unknown format: %v", err)
	}
	r, err := Parse(strings.NewReader(""), FormatLCOV, Options{Root: fakeRoot})
	if err != nil || r.Coverage == nil || len(r.Coverage) != 0 || len(r.Skipped) != 0 {
		t.Errorf("empty lcov: %v %+v", err, r)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestReadErrors(t *testing.T) {
	for _, f := range []Format{FormatLCOV, FormatGoCover, FormatCobertura, FormatOpenCover} {
		if _, err := Parse(errReader{}, f, Options{Root: fakeRoot}); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Errorf("%s: err = %v", f, err)
		}
	}
}

func TestParseFile(t *testing.T) {
	root := testdataRoot(t)
	tests := []struct {
		file string
		want string // one expected key
	}{
		{"lcov_basic.info", "src/app.c"},
		{"gocover.out", "example.com/app/main.go"},
		{"cobertura.xml", "srcs/a/y.py"},
		{"opencover.xml", "src/App.cs"},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			r, err := ParseFile(filepath.Join("testdata", tc.file), Options{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			if r.Coverage[tc.want] == nil {
				t.Errorf("missing %q in %v", tc.want, keys(r.Coverage))
			}
		})
	}
	if _, err := ParseFile(filepath.Join("testdata", "srcs", "a", "y.py"), Options{Root: root}); err == nil || !strings.Contains(err.Error(), "cannot detect") {
		t.Errorf("unknown format: %v", err)
	}
	if _, err := ParseFile(filepath.Join("testdata", "missing.info"), Options{Root: root}); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := ParseFile(filepath.Join("testdata"), Options{Root: root}); err == nil {
		t.Error("directory accepted")
	}
}

func TestDetect(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Format
		ok   bool
	}{
		{"gocover", "mode: set\nx.go:1.1,2.2 1 1\n", FormatGoCover, true},
		{"gocover BOM", "\xef\xbb\xbfmode: count\n", FormatGoCover, true},
		{"lcov TN", "TN:\nSF:a\n", FormatLCOV, true},
		{"lcov SF", "SF:a.c\nDA:1,1\n", FormatLCOV, true},
		{"lcov after blank", "\r\n\r\nSF:a.c\n", FormatLCOV, true},
		{"cobertura", "<coverage line-rate=\"1\">", FormatCobertura, true},
		{"cobertura bare", "<coverage>", FormatCobertura, true},
		{"cobertura selfclose", "<coverage/>", FormatCobertura, true},
		{"cobertura decl doctype comment BOM", "\xef\xbb\xbf<?xml version=\"1.0\"?>\n<!-- c -->\n<!DOCTYPE coverage SYSTEM \"x.dtd\">\n<coverage>", FormatCobertura, true},
		{"cobertura internal subset", "<!DOCTYPE coverage [ <!ENTITY a \"b\"> ]>\n<coverage>", FormatCobertura, true},
		{"opencover", "<?xml version=\"1.0\"?><CoverageSession xmlns:xsi=\"x\">", FormatOpenCover, true},
		{"opencover bare", "<CoverageSession>", FormatOpenCover, true},
		{"coverage-like name", "<coverageX>", "", false},
		{"session-like name", "<CoverageSessionX>", "", false},
		{"other xml", "<html><body/></html>", "", false},
		{"unterminated decl", "<?xml version", "", false},
		{"unterminated comment", "<!-- abc", "", false},
		{"unterminated doctype", "<!DOCTYPE coverage [", "", false},
		{"coverage cut off", "<coverage", FormatCobertura, true},
		{"empty", "", "", false},
		{"text", "hello world\n", "", false},
		{"mode without space", "mode:set\n", "", false},
		{"late lcov beyond 4KiB", strings.Repeat("x\n", 3000) + "SF:a\n", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Detect([]byte(tc.in))
			if got != tc.want || ok != tc.ok {
				t.Errorf("Detect = %q,%v want %q,%v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestNormalizePath(t *testing.T) {
	tests := []struct {
		root, name, want string
		ok               bool
	}{
		{"/r", "a/b.go", "a/b.go", true},
		{"/r", "./a//b.go", "a/b.go", true},
		{"/r", `a\b\c.go`, "a/b/c.go", true},
		{"/r", "/r/a.go", "a.go", true},
		{"/r/", "/r/x/../a.go", "a.go", true},
		{"/r", "/r//a.go", "a.go", true},
		{"/", "/a.go", "a.go", true},
		{"/r", "/r", "", false},
		{"/r", "/r/", "", false},
		{"/r", "/rr/a.go", "", false},
		{"/r", "/other/a.go", "", false},
		{"/r", "/r/../etc/passwd", "", false},
		{"/r", "/r/a/../../etc/passwd", "", false},
		{"/r", "../a.go", "", false},
		{"/r", "a/../../a.go", "", false},
		{"/r", "..", "", false},
		{"/r", ".", "", false},
		{"/r", "", "", false},
		{"/r", "a\x00b", "", false},
		{"/r", `..\a.go`, "", false},
		{"/r", "//server/share/a.go", "", false},
		{`C:\repo`, `C:\repo\src\a.go`, "src/a.go", true},
		{`C:\repo`, `c:\repo\src\a.go`, "src/a.go", true},
		{`c:\repo`, `C:/repo/src/a.go`, "src/a.go", true},
		{`C:\repo\`, `C:\repo\a.go`, "a.go", true},
		{`C:\repo`, `D:\repo\a.go`, "", false},
		{`C:\repo`, `C:\repository\a.go`, "", false},
		{`C:\repo`, `C:\repo\..\x\a.go`, "", false},
		{`C:\repo`, `C:..\a.go`, "", false},
		{"/r", `C:\repo\a.go`, "", false},
		{`C:\repo`, "/repo/a.go", "", false},
	}
	for _, tc := range tests {
		got, ok := normalizePath(tc.root, tc.name)
		if got != tc.want || ok != tc.ok {
			t.Errorf("normalizePath(%q,%q) = %q,%v want %q,%v", tc.root, tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestWindowsRootLCOV(t *testing.T) {
	in := "SF:C:\\Repo\\src\\a.c\nDA:1,1\nend_of_record\nSF:c:\\elsewhere\\b.c\nDA:1,1\nend_of_record\nSF:d:\\repo\\src\\a.c\nDA:1,1\nend_of_record\n"
	r, err := Parse(strings.NewReader(in), FormatLCOV, Options{Root: `c:\repo`})
	if err != nil {
		t.Fatal(err)
	}
	// "Repo" differs from "repo" in more than the drive letter: not mapped.
	checkCoverage(t, r.Coverage, map[string]wantFile{})
	in = strings.Replace(in, `C:\Repo`, `C:\repo`, 1)
	r, err = Parse(strings.NewReader(in), FormatLCOV, Options{Root: `c:\repo`})
	if err != nil {
		t.Fatal(err)
	}
	checkCoverage(t, r.Coverage, map[string]wantFile{"src/a.c": {lines: map[int]int{1: 1}}})
	if len(r.Skipped) != 2 {
		t.Errorf("skipped = %q", r.Skipped)
	}
}

func TestPathTraversalAllFormats(t *testing.T) {
	root := fakeRoot
	evil := []string{"../x.go", "../../etc/passwd", "a/../../x.go", `..\x.go`, "/etc/passwd", `C:\Windows\x.go`}
	for _, name := range evil {
		inputs := map[Format]string{
			FormatLCOV:      "SF:" + name + "\nDA:1,1\nend_of_record\n",
			FormatGoCover:   "mode: set\n" + name + ":1.1,2.2 1 1\n",
			FormatCobertura: `<coverage><packages><package><classes><class filename="` + name + `"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>`,
			FormatOpenCover: `<CoverageSession><Modules><Module><Files><File uid="1" fullPath="` + name + `"/></Files><Classes><Class><Methods><Method><FileRef uid="1"/><SequencePoints><SequencePoint vc="1" sl="1"/></SequencePoints></Method></Methods></Class></Classes></Module></Modules></CoverageSession>`,
		}
		for f, in := range inputs {
			r, err := Parse(strings.NewReader(in), f, Options{Root: root})
			if err != nil {
				t.Errorf("%s %q: %v", f, name, err)
				continue
			}
			if len(r.Coverage) != 0 {
				t.Errorf("%s %q imported: %v", f, name, keys(r.Coverage))
			}
			if len(r.Skipped) != 1 {
				t.Errorf("%s %q: skipped = %q", f, name, r.Skipped)
			}
		}
	}
}

func TestSkippedSortedDeduplicated(t *testing.T) {
	in := "SF:/z\nDA:1,1\nend_of_record\nSF:/a\nDA:1,1\nend_of_record\nSF:/z\nDA:1,1\nend_of_record\n"
	r, err := Parse(strings.NewReader(in), FormatLCOV, Options{Root: fakeRoot})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/a", "/z"}; !reflect.DeepEqual(r.Skipped, want) {
		t.Errorf("skipped = %q, want %q", r.Skipped, want)
	}
}

func TestDeterministic(t *testing.T) {
	a := mustParseFixture(t, "cobertura.xml", FormatCobertura, Options{Root: testdataRoot(t)})
	b := mustParseFixture(t, "cobertura.xml", FormatCobertura, Options{Root: testdataRoot(t)})
	if !reflect.DeepEqual(a, b) {
		t.Error("two parses differ")
	}
}

func TestMerge(t *testing.T) {
	dst := model.Coverage{
		"a.go": {Path: "a.go", Lines: map[int]int{1: 1, 2: 0}, Branches: map[int]model.BranchCount{1: {Total: 2, Covered: 1}}},
	}
	src := model.Coverage{
		"a.go": {Path: "a.go", Lines: map[int]int{2: 3, 3: 4, 9: maxHits}, Branches: map[int]model.BranchCount{
			1: {Total: 4, Covered: 0},
			2: {Total: 1, Covered: 5},
		}},
		"b.go":   {Path: "b.go", Lines: map[int]int{7: 1}, Branches: map[int]model.BranchCount{7: {Total: 2, Covered: 2}}},
		"nil.go": nil,
		"c.go":   {Lines: nil},
	}
	dst["a.go"].Lines[9] = 5
	Merge(dst, src)
	checkCoverage(t, dst, map[string]wantFile{
		"a.go": {
			lines:    map[int]int{1: 1, 2: 3, 3: 4, 9: maxHits},
			branches: map[int]model.BranchCount{1: {Total: 4, Covered: 1}, 2: {Total: 1, Covered: 1}},
		},
		"b.go": {lines: map[int]int{7: 1}, branches: map[int]model.BranchCount{7: {Total: 2, Covered: 2}}},
		"c.go": {lines: map[int]int{}},
	})
	// Mutating the merged result must not touch src.
	dst["b.go"].Lines[7] = 100
	if src["b.go"].Lines[7] != 1 {
		t.Error("Merge aliased src")
	}
	// dst entry with nil Lines.
	d2 := model.Coverage{"x": {Path: "x"}}
	Merge(d2, model.Coverage{"x": {Lines: map[int]int{1: 1}}})
	if d2["x"].Lines[1] != 1 {
		t.Errorf("nil Lines dst: %v", d2["x"])
	}
}

func TestSum(t *testing.T) {
	c := model.Coverage{
		"a.go": {Lines: map[int]int{1: 1, 2: 0, 3: 2}, Branches: map[int]model.BranchCount{2: {Total: 2, Covered: 1}, 3: {Total: 4, Covered: 4}}},
		"b.go": {Lines: map[int]int{5: 0}},
		"n.go": nil,
	}
	only := model.LineSet{}
	only.Add("a.go", 2)
	only.Add("a.go", 3)
	only.Add("b.go", 99)
	only.Add("zzz.go", 1)
	tests := []struct {
		name string
		only model.LineSet
		want Totals
	}{
		{"all", nil, Totals{Lines: 4, CoveredLines: 2, Branches: 6, CoveredBranches: 5}},
		{"subset", only, Totals{Lines: 2, CoveredLines: 1, Branches: 6, CoveredBranches: 5}},
		{"empty set", model.LineSet{}, Totals{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Sum(c, tc.only); got != tc.want {
				t.Errorf("Sum = %+v, want %+v", got, tc.want)
			}
		})
	}
	if got := Sum(nil, nil); got != (Totals{}) {
		t.Errorf("Sum(nil) = %+v", got)
	}
}

func TestHelpers(t *testing.T) {
	if v, err := parseCount("00012"); err != nil || v != 12 {
		t.Errorf("parseCount = %d, %v", v, err)
	}
	for _, s := range []string{"", "-1", "+1", "1.5", "x"} {
		if _, err := parseCount(s); err == nil {
			t.Errorf("parseCount(%q) accepted", s)
		}
	}
	if v, err := parseLineNo("-99999999999999999999"); err != nil || validLine(v) {
		t.Errorf("parseLineNo overflow = %d, %v", v, err)
	}
	if v, err := parseLineNo("99999999999999999999"); err != nil || validLine(v) {
		t.Errorf("parseLineNo overflow = %d, %v", v, err)
	}
	if _, err := parseLineNo("1.0"); err == nil {
		t.Error("parseLineNo(1.0) accepted")
	}
	if satAdd(maxHits, 1) != maxHits || satAdd(1, 2) != 3 {
		t.Error("satAdd")
	}
	for _, line := range []int{0, -1, maxLineNumber + 1} {
		if validLine(line) {
			t.Errorf("validLine(%d)", line)
		}
	}
	if !validLine(1) || !validLine(maxLineNumber) {
		t.Error("validLine bounds")
	}
}

// TestRealGoProfile generates a profile with the go tool, if it is available,
// and imports it.
func TestRealGoProfile(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not available")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/tiny\n\ngo 1.21\n")
	write("tiny.go", "package tiny\n\nfunc Abs(x int) int {\n\tif x < 0 {\n\t\treturn -x\n\t}\n\treturn x\n}\n\nfunc Unused() int {\n\treturn 1\n}\n")
	write("tiny_test.go", "package tiny\n\nimport \"testing\"\n\nfunc TestAbs(t *testing.T) {\n\tif Abs(3) != 3 {\n\t\tt.Fatal()\n\t}\n}\n")
	cmd := exec.Command(goBin, "test", "-count=1", "-coverprofile=cover.out", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("go test failed in this environment: %v\n%s", err, out)
	}
	r, err := ParseFile(filepath.Join(dir, "cover.out"), Options{Root: dir, GoModule: "example.com/tiny"})
	if err != nil {
		t.Fatal(err)
	}
	fc := r.Coverage["tiny.go"]
	if fc == nil {
		t.Fatalf("tiny.go missing: %v (skipped %q)", keys(r.Coverage), r.Skipped)
	}
	if fc.Lines[7] < 1 || fc.Lines[11] != 0 {
		t.Errorf("unexpected lines %v", fc.Lines)
	}
	if got := Sum(r.Coverage, nil); got.Lines == 0 || got.CoveredLines == 0 || got.CoveredLines >= got.Lines {
		t.Errorf("totals %+v", got)
	}
}

// checkInvariants is the property every parser result must satisfy.
func checkInvariants(t *testing.T, c model.Coverage) {
	t.Helper()
	for p, fc := range c {
		bad := p == "" || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") ||
			path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..")
		if bad {
			t.Fatalf("unsafe key %q", p)
		}
		if fc == nil || fc.Path != p {
			t.Fatalf("key %q has file %+v", p, fc)
		}
		for l := range fc.Lines {
			if !validLine(l) {
				t.Fatalf("%s: line %d out of range", p, l)
			}
		}
	}
}

func FuzzLCOV(f *testing.F) {
	for _, n := range []string{"lcov_basic.info", "lcov_crlf.info", "lcov_dup.info", "lcov_paths.info", "lcov_bad_da_text.info"} {
		f.Add(readFixture(f, n))
	}
	f.Add([]byte("SF:..\\..\\x\nDA:1,1\n"))
	f.Add([]byte("SF:/repo/root/../root/a.c\nDA:9999999999,1\nBRDA:1,2,3,-\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(strings.NewReader(string(data)), FormatLCOV, Options{Root: fakeRoot, MaxBytes: 1 << 20})
		if err != nil {
			return
		}
		checkInvariants(t, r.Coverage)
	})
}

func FuzzGoCover(f *testing.F) {
	for _, n := range []string{"gocover.out", "gocover_multi.out"} {
		f.Add(readFixture(f, n), "example.com/app", "")
	}
	f.Add([]byte("mode: set\nm/../../x.go:1.1,2.2 1 1\nm/a\\b.go:1.1,1.2 1 1\n"), "m", "sub\\dir")
	f.Add([]byte("mode: set\n/repo/root/x.go:1.1,2.2 1 1\n"), "", "..")
	f.Fuzz(func(t *testing.T, data []byte, module, dir string) {
		r, err := Parse(strings.NewReader(string(data)), FormatGoCover, Options{Root: fakeRoot, GoModule: module, GoModDir: dir, MaxBytes: 1 << 20})
		if err != nil {
			return
		}
		checkInvariants(t, r.Coverage)
	})
}

// Many wide blocks, each under maxSpan, must hit the total span budget instead
// of being expanded line by line.
func TestTotalSpanBudget(t *testing.T) {
	blocks := maxTotalSpan/maxSpan + 2

	var g strings.Builder
	g.WriteString("mode: set\n")
	for i := 0; i < blocks; i++ {
		fmt.Fprintf(&g, "srcs/a.go:1.1,%d.1 1 1\n", maxSpan)
	}
	_, err := Parse(strings.NewReader(g.String()), FormatGoCover, Options{Root: testdataRoot(t)})
	if err == nil || !strings.Contains(err.Error(), "in total") {
		t.Fatalf("gocover: got error %v, want total span error", err)
	}

	var x strings.Builder
	x.WriteString(`<CoverageSession><Modules><Module><Files><File uid="1" fullPath="` + fakeRoot + `/a.cs"/></Files><Classes><Class><Methods><Method><FileRef uid="1"/><SequencePoints>`)
	for i := 0; i < blocks; i++ {
		fmt.Fprintf(&x, `<SequencePoint vc="1" sl="1" el="%d" fileid="1"/>`, maxSpan)
	}
	x.WriteString(`</SequencePoints></Method></Methods></Class></Classes></Module></Modules></CoverageSession>`)
	_, err = Parse(strings.NewReader(x.String()), FormatOpenCover, Options{Root: fakeRoot})
	if err == nil || !strings.Contains(err.Error(), "in total") {
		t.Fatalf("opencover: got error %v, want total span error", err)
	}
}

func TestSpendWithinBudget(t *testing.T) {
	b := &builder{}
	if err := b.spend(1, maxTotalSpan); err != nil {
		t.Fatalf("exact budget: %v", err)
	}
	if err := b.spend(5, 4); err != nil { // empty range costs nothing
		t.Fatalf("empty range: %v", err)
	}
	if err := b.spend(1, 1); err == nil {
		t.Fatal("over budget: no error")
	}
}
