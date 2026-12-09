package runner

import (
	"context"
	"strings"
	"testing"
)

// An embedded python entry (the Bandit launch) must see the install it runs
// from in GATELO_ENGINE_DIR, because the script cannot find it otherwise under
// -I -S. A file entry, whose path already names the install, gets no such
// variable.
func TestEmbeddedPythonLaunchGetsEngineDir(t *testing.T) {
	in, opts := embeddedEntryInstall(t)
	if res := Run(context.Background(), r14adapter{}, "", in.root, opts); res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
	want := "GATELO_ENGINE_DIR=" + in.dir
	if !containsLine(in.lines(t, "env"), want) {
		t.Errorf("embedded launch env lacks %q", want)
	}
}

func TestFileEntryLaunchHasNoEngineDir(t *testing.T) {
	in := r14new(t)
	if res := Run(context.Background(), r14adapter{}, "", in.root, in.options("python")); res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
	for _, line := range in.lines(t, "env") {
		if strings.HasPrefix(line, "GATELO_ENGINE_DIR=") {
			t.Errorf("file entry launch saw %q", line)
		}
	}
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}
