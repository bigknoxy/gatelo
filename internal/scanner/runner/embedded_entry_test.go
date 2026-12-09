package runner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// embeddedEntryInstall is a fake install whose entry is embedded: the runner
// gets the bytes, not a path.
func embeddedEntryInstall(t *testing.T) (r14install, Options) {
	t.Helper()
	in := r14new(t)
	opts := in.options("python")
	opts.Entry = ""
	opts.EntryContent = []byte("entry\n")
	opts.EntryFile = "entry.py"
	return in, opts
}

// entryArg is the script path the interpreter was given: the first argument
// after the python flags.
func entryArg(t *testing.T, in r14install) string {
	t.Helper()
	got := in.lines(t, "argv")
	for i, l := range got {
		if l == "--out" && i > 0 {
			return got[i-1]
		}
	}
	t.Fatalf("no entry in argv %q", got)
	return ""
}

func TestEmbeddedEntryLaunchesFromTempDir(t *testing.T) {
	in, opts := embeddedEntryInstall(t)
	res := Run(context.Background(), r14adapter{}, "", in.root, opts)
	if res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
	entry := entryArg(t, in)
	if filepath.Ext(entry) != ".py" {
		t.Errorf("entry %q lacks the extension", entry)
	}
	if filepath.Dir(entry) == filepath.Dir(in.dir) || strings.HasPrefix(entry, in.dir) {
		t.Errorf("entry %q lies beside or inside the install", entry)
	}
	// Removed after the run, with its directory.
	if _, err := os.Lstat(filepath.Dir(entry)); !os.IsNotExist(err) {
		t.Errorf("entry directory survived the run (%v)", err)
	}
	// Nothing was written beside the install.
	ents, _ := os.ReadDir(filepath.Dir(in.dir))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".gatelo-entry") {
			t.Errorf("stray %s beside the install", e.Name())
		}
	}
}

func TestEmbeddedEntryContentAndModes(t *testing.T) {
	in, opts := embeddedEntryInstall(t)
	// The interpreter copies what it is given before it exits.
	r14write(t, in.interpreter, "#!/bin/sh\n"+
		"for a; do last_before=$prev; prev=$a; if [ \"$a\" = --out ]; then e=$last_before; fi; done\n"+
		"cp \"$e\" '"+in.log+"/copy'\n"+
		"stat -f %Lp \"$e\" > '"+in.log+"/mode' 2>/dev/null || stat -c %a \"$e\" > '"+in.log+"/mode'\n"+
		"stat -f %Lp \"$(dirname \"$e\")\" > '"+in.log+"/dmode' 2>/dev/null || stat -c %a \"$(dirname \"$e\")\" > '"+in.log+"/dmode'\n"+
		"while [ \"$1\" != --out ]; do shift; done\n"+
		"printf '%s' '"+emptySARIF+"' > \"$2\"\n")
	res := Run(context.Background(), r14adapter{}, "", in.root, opts)
	if res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
	if got := in.lines(t, "copy"); len(got) != 1 || got[0] != "entry" {
		t.Errorf("content %q", got)
	}
	if got := in.lines(t, "mode")[0]; got != "400" && got != "500" {
		t.Errorf("file mode %s", got)
	}
	if got := in.lines(t, "dmode")[0]; got != "700" {
		t.Errorf("dir mode %s", got)
	}
}

func TestEmbeddedEntryRemovedAfterFailedRun(t *testing.T) {
	in, opts := embeddedEntryInstall(t)
	r14write(t, in.interpreter, "#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+in.log+"/argv'\nexit 3\n")
	res := Run(context.Background(), r14adapter{}, "", in.root, opts)
	if res.Status == StatusOK {
		t.Fatal("ok")
	}
	entry := entryArg(t, in)
	if _, err := os.Lstat(entry); !os.IsNotExist(err) {
		t.Errorf("entry survived a failed run (%v)", err)
	}
}

func TestEmbeddedEntryLaunchOptionsRefused(t *testing.T) {
	for name, edit := range map[string]func(*Options){
		"both entry and content": func(o *Options) { o.Entry = filepath.Join(o.InstallDir, "x.py") },
		"no file name":           func(o *Options) { o.EntryFile = "" },
		"path as file name":      func(o *Options) { o.EntryFile = "../x.py" },
		"no install dir":         func(o *Options) { o.InstallDir = "" },
		"no interpreter":         func(o *Options) { o.Interpreter = "" },
	} {
		t.Run(name, func(t *testing.T) {
			in, opts := embeddedEntryInstall(t)
			edit(&opts)
			res := Run(context.Background(), r14adapter{}, "", in.root, opts)
			if res.Status == StatusOK {
				t.Fatal("accepted")
			}
			in.notStarted(t)
		})
	}
}

func TestEntryContentNeedsInterpreter(t *testing.T) {
	in := r14new(t)
	res := Run(context.Background(), r14adapter{}, "/bin/true", in.root, Options{EntryContent: []byte("x"), EntryFile: "e.py"})
	if res.Status == StatusOK {
		t.Fatalf("status %v", res.Status)
	}
}

type nodeAdapter struct{ r14adapter }

func (nodeAdapter) Argv(exe, root, out string) []string { return []string{exe, "--out", out} }

// TestEmbeddedNodeEntryResolvesInstalledPackage runs a real node: an embedded
// entry lies in a temp directory outside the install, yet require() finds a
// package in <install>/node_modules and nothing in an ancestor's node_modules.
func TestEmbeddedNodeEntryResolvesInstalledPackage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	if runtime.GOOS == "windows" {
		t.Skip("unix paths")
	}
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	install := filepath.Join(base, "cache", "engines", "k")
	runtimeDir := filepath.Join(base, "cache", "runtimes", "node")
	for _, d := range []string{root, filepath.Join(install, "node_modules", "dep"), runtimeDir, filepath.Join(runtimeDir, "bin")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r14write(t, filepath.Join(install, "node_modules", "dep", "index.js"), "module.exports = 'from-install';\n")
	// A decoy in an ancestor of the install must stay invisible.
	if err := os.MkdirAll(filepath.Join(base, "cache", "node_modules", "decoy"), 0o700); err != nil {
		t.Fatal(err)
	}
	r14write(t, filepath.Join(base, "cache", "node_modules", "decoy", "index.js"), "module.exports = 1;\n")
	interp := filepath.Join(runtimeDir, "bin", "node")
	// The interpreter must lie inside the runtime directory; a wrapper keeps
	// the real node (which may need its own libraries) where it is.
	r14write(t, interp, "#!/bin/sh\nexec '"+node+"' \"$@\"\n")
	script := `'use strict';
const fs = require('fs');
const dep = require('dep');
let decoy = 'hidden';
try { require('decoy'); decoy = 'visible'; } catch (e) { if (e.code !== 'MODULE_NOT_FOUND') throw e; }
const out = process.argv[process.argv.indexOf('--out') + 1];
if (dep !== 'from-install' || decoy !== 'hidden') process.exit(7);
fs.writeFileSync(out, '` + emptySARIF + `');
`
	opts := Options{Interpreter: interp, InstallDir: install, Runtimes: map[string]string{"node": runtimeDir},
		EntryContent: []byte(script), EntryFile: "entry.js"}
	res := Run(context.Background(), nodeAdapter{}, "", root, opts)
	if res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
}
