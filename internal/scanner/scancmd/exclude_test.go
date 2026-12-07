package scancmd

import (
	"bytes"
	"testing"

	"gatelo/internal/scanner/model"
)

func TestExcludedMatching(t *testing.T) {
	tests := []struct {
		patterns []string
		path     string
		want     bool
	}{
		{[]string{"vendor/**"}, "vendor/a.go", true},
		{[]string{"vendor/**"}, "vendor/x/y/z.go", true},
		{[]string{"vendor/**"}, "src/vendor/a.go", false},
		{[]string{"**/vendor/**"}, "src/vendor/a.go", true},
		{[]string{"**/*.generated.cs"}, "a/b/x.generated.cs", true},
		{[]string{"**/*.generated.cs"}, "x.generated.cs", true},
		{[]string{"**/*.generated.cs"}, "a/x.cs", false},
		{[]string{"src.go"}, "src.go", true},
		{[]string{"src.go"}, "dir/src.go", false},
		{[]string{"*.go"}, "dir/src.go", false},
		{[]string{"nope/**", "src.go"}, "src.go", true},
		{nil, "src.go", false},
	}
	for _, tc := range tests {
		if got := excluded(tc.patterns, tc.path); got != tc.want {
			t.Errorf("excluded(%v, %q) = %v, want %v", tc.patterns, tc.path, got, tc.want)
		}
	}
}

func TestExcludeFindingsAndCoverage(t *testing.T) {
	fs := []model.Finding{
		{Location: model.Location{Path: "vendor/a.go"}},
		{Location: model.Location{Path: "app/b.go"}},
	}
	got := excludeFindings(fs, []string{"vendor/**"})
	if len(got) != 1 || got[0].Location.Path != "app/b.go" {
		t.Fatalf("findings = %+v", got)
	}
	cov := model.Coverage{"vendor/a.go": {Path: "vendor/a.go"}, "app/b.go": {Path: "app/b.go"}}
	cov = excludeCoverage(cov, []string{"vendor/**"})
	if _, ok := cov["vendor/a.go"]; ok || len(cov) != 1 {
		t.Fatalf("coverage = %+v", cov)
	}
}

func TestExcludedFileFindingDoesNotFailGate(t *testing.T) {
	gateCfg := "version: 1\ngate:\n  conditions:\n    - metric: new_findings\n      min_severity: major\n      op: gt\n      threshold: 0\n"
	for _, tc := range []struct {
		name, exclude string
		code          int
	}{
		{"not excluded", "", 1},
		{"excluded", "sources:\n  exclude: [\"src.*\"]\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := testRepo(t)
			write(t, root, "gatelo.yml", gateCfg+tc.exclude)
			write(t, root, "input.sarif", fixtureSARIFResults("tool", findingSpec{"R1", 1, false}))
			var out, errb bytes.Buffer
			if code := Run([]string{"--local", "--root", root, "--sarif", "input.sarif"}, &out, &errb); code != tc.code {
				t.Fatalf("code=%d want %d stderr=%s stdout=%s", code, tc.code, errb.String(), out.String())
			}
		})
	}
}
