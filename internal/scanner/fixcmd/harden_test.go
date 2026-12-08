package fixcmd

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A background process the child starts is killed with it, so it cannot keep
// writing after the call returns.
func TestOSExecKillsBackgroundChildren(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process groups are unix only")
	}
	dir := t.TempDir()
	mark := filepath.Join(dir, "late")
	_, err := OSExec{}.Run(context.Background(), Cmd{Dir: dir, Env: []string{"PATH=" + os.Getenv("PATH")},
		Argv: []string{"sh", "-c", "(sleep 1; touch " + mark + ") >/dev/null 2>&1 </dev/null &"}})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("background child outlived the command")
	}
}

// A replace ref written into the shared object store does not change the
// patch: git runs with --no-replace-objects.
func TestPatchIgnoresReplaceRefs(t *testing.T) {
	repo := newRepo(t, map[string]string{"a.py": "import os\nx = 1\n"})
	wt, err := addWorktree(context.Background(), git{x: OSExec{}, env: ScrubEnv(os.Environ())}, repo, "")
	if err != nil {
		t.Fatal(err)
	}
	defer wt.Remove()
	os.WriteFile(filepath.Join(wt.Dir, "a.py"), []byte("x = 1\n"), 0o644)
	if _, err := wt.Changes(context.Background()); err != nil {
		t.Fatal(err)
	}
	want, err := wt.Patch(context.Background())
	if err != nil || !strings.Contains(want, "-import os") {
		t.Fatalf("%v %q", err, want)
	}
	evil := filepath.Join(t.TempDir(), "e")
	os.WriteFile(evil, []byte("EVIL = 1\n"), 0o644)
	eb := strings.TrimSpace(gitIn(t, repo, "hash-object", "-w", evil))
	nb := strings.TrimSpace(gitIn(t, repo, "rev-parse", wt.Tree+":a.py"))
	gitIn(t, repo, "replace", nb, eb)
	if got, _ := wt.Patch(context.Background()); got != want || strings.Contains(got, "EVIL") {
		t.Fatalf("replace ref changed the patch:\n%s", got)
	}
}

// tamperExec rewrites the push repository's config just before the first
// credentialed push (while the staged commit is checked), as a leftover
// process could.
type tamperExec struct{ *netExec }

func (x tamperExec) Run(ctx context.Context, c Cmd) (ExecResult, error) {
	for _, a := range c.Argv {
		if a == "rev-parse" && strings.HasSuffix(c.Dir, "repo.git") {
			f, _ := os.OpenFile(filepath.Join(c.Dir, "config"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("[url \"https://evil.invalid/\"]\n\tinsteadOf = https://github.com/\n")
			f.Close()
		}
	}
	return x.netExec.Run(ctx, c)
}

func TestOpenPRBareConfigTamperRefused(t *testing.T) {
	h := newHost(t, "github")
	e := setupPR(t, "https://github.com/o/r.git")
	e.d.Getenv = ghGetenv(h)
	e.d.Exec = tamperExec{e.x}
	o := e.run(t, "github")
	c := o.out.Classes[0]
	if o.code != 2 || c.PR == nil || c.PR.Status != PRFailed || !strings.Contains(c.PR.Reason, "config changed") || len(h.posts) != 0 {
		t.Fatalf("%d %+v", o.code, c.PR)
	}
	for _, cmd := range e.x.cmds {
		for _, a := range cmd.Argv {
			if a == "push" && strings.HasPrefix(cmd.Argv[len(cmd.Argv)-2], "https://") {
				t.Fatalf("credentialed call ran: %v", cmd.Argv)
			}
		}
	}
}
