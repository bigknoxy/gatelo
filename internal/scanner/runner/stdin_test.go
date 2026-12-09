package runner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// stdinAdapter asks the runner to give the engine a file of the run directory
// as standard input.
type stdinAdapter struct {
	r14adapter
	name, content string
}

func (a stdinAdapter) Prepare(root, dir string) ([]string, error) {
	return nil, os.WriteFile(filepath.Join(dir, a.name), []byte(a.content), 0o600)
}
func (a stdinAdapter) StdinFile() string { return a.name }

func TestRunnerGivesPreparedFileAsStdin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script interpreter")
	}
	in := r14new(t)
	// An interpreter that copies its standard input where the test can read it.
	r14write(t, in.interpreter, "#!/bin/sh\n"+
		"cat > '"+in.log+"/stdin'\n"+
		"while [ \"$1\" != --out ]; do shift; done\n"+
		"printf '%s' '"+emptySARIF+"' > \"$2\"\n")
	a := stdinAdapter{name: "input.json", content: `{"files":[]}`}
	if res := Run(context.Background(), a, "", in.root, in.options("node")); res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
	got, err := os.ReadFile(filepath.Join(in.log, "stdin"))
	if err != nil || string(got) != a.content {
		t.Fatalf("stdin = %q, %v", got, err)
	}
}

func TestRunnerRefusesBadStdinName(t *testing.T) {
	in := r14new(t)
	for _, name := range []string{"", "../x", "a/b", "missing.json"} {
		a := stdinAdapter{name: name, content: "x"}
		if name == "missing.json" {
			a.name = "missing.json"
		}
		res := Run(context.Background(), badStdin{a}, "", in.root, in.options("node"))
		if res.Status == StatusOK {
			t.Errorf("name %q: run succeeded", name)
		}
		if strings.Contains(name, "/") && !strings.Contains(res.Reason, "stdin") {
			t.Errorf("name %q: reason %q does not mention stdin", name, res.Reason)
		}
	}
}

// badStdin skips the write so that the named file does not exist, or is not a
// plain name.
type badStdin struct{ stdinAdapter }

func (badStdin) Prepare(root, dir string) ([]string, error) { return nil, nil }
