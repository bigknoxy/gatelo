package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// r14adapter has a command line with several arguments, so order is visible.
type r14adapter struct{ argv0 string }

func (r14adapter) Name() string { return "r14" }
func (a r14adapter) Argv(exe, root, out string) []string {
	if a.argv0 != "" {
		exe = a.argv0
	}
	return []string{exe, "--out", out, "-I", "last arg"}
}
func (r14adapter) Succeeded(code int) bool { return code == 0 }

type r14env struct {
	r14adapter
	got *EnvInput
	add []string
}

func (a r14env) Env(in EnvInput) ([]string, error) { *a.got = in; return a.add, nil }

type r14install struct {
	root, log, dir, runtimeDir, entry, interpreter string
}

// r14new builds a fake engine and runtime install. The interpreter is a shell
// script that logs its command line and environment and writes empty SARIF.
func r14new(t *testing.T) r14install {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script interpreter")
	}
	base := t.TempDir()
	in := r14install{
		root:       filepath.Join(base, "repo"),
		log:        filepath.Join(base, "log"),
		dir:        filepath.Join(base, "engine"),
		runtimeDir: filepath.Join(base, "runtime"),
	}
	in.entry = filepath.Join(in.dir, "boot.py")
	in.interpreter = filepath.Join(in.runtimeDir, "bin", "interp")
	for _, d := range []string{in.root, in.log, in.dir, filepath.Dir(in.interpreter)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r14write(t, in.entry, "entry\n")
	r14write(t, in.interpreter, "#!/bin/sh\n"+
		"printf '%s\\n' \"$0\" \"$@\" > '"+in.log+"/argv'\n"+
		"/usr/bin/env > '"+in.log+"/env'\n"+
		"while [ \"$1\" != --out ]; do shift; done\n"+
		"printf '%s' '"+emptySARIF+"' > \"$2\"\n")
	return in
}

func r14write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
}

func (in r14install) options(kind string) Options {
	return Options{Interpreter: in.interpreter, Entry: in.entry, InstallDir: in.dir,
		Runtimes: map[string]string{kind: in.runtimeDir}}
}

func (in r14install) lines(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(in.log, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func (in r14install) notStarted(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(in.log, "argv")); !os.IsNotExist(err) {
		t.Fatalf("the interpreter was started (stat error %v)", err)
	}
}

func TestR14ArgvOrder(t *testing.T) {
	for kind, flags := range map[string][]string{
		"python": {"-I", "-S", "-B"},
		"node":   {"--no-addons", "--no-global-search-paths"},
	} {
		t.Run(kind, func(t *testing.T) {
			in := r14new(t)
			res := Run(context.Background(), r14adapter{}, "", in.root, in.options(kind))
			if res.Status != StatusOK {
				t.Fatal(res.Status, res.Reason, res.StderrTail)
			}
			got := in.lines(t, "argv")
			want := append([]string{in.interpreter}, flags...)
			if kind == "node" {
				// The bootstrap, then the install it confines to. Its location is
				// checked by TestNodeBootstrapInPerRunDir.
				boot := got[1+len(flags)]
				if filepath.Base(boot) != nodeBootstrapName {
					t.Fatalf("bootstrap %q is not %s", boot, nodeBootstrapName)
				}
				want = append(want, boot, in.dir)
			}
			want = append(want, in.entry, "--out")
			n := len(want)
			if len(got) != n+3 || !reflect.DeepEqual(got[:n], want) || filepath.Base(got[n]) != "result.sarif" ||
				!reflect.DeepEqual(got[n+1:], []string{"-I", "last arg"}) {
				t.Fatalf("argv = %q, want %q <out> -I \"last arg\"", got, want)
			}
		})
	}
}

func TestR14EnvironmentDoesNotLeak(t *testing.T) {
	for _, kv := range [][2]string{
		{"PYTHONPATH", "/evil"}, {"PYTHONHOME", "/evil"}, {"PYTHONSTARTUP", "/evil"}, {"PYTHONUSERBASE", "/evil"},
		{"NODE_OPTIONS", "--require=/evil"}, {"NODE_PATH", "/evil"}, {"NODE_EXTRA_CA_CERTS", "/evil"},
	} {
		t.Setenv(kv[0], kv[1])
	}
	for _, kind := range []string{"python", "node"} {
		in := r14new(t)
		if res := Run(context.Background(), r14adapter{}, "", in.root, in.options(kind)); res.Status != StatusOK {
			t.Fatal(res.Status, res.Reason)
		}
		for _, line := range in.lines(t, "env") {
			if strings.HasPrefix(line, "PYTHON") || strings.HasPrefix(line, "NODE_") {
				t.Errorf("%s engine saw %q", kind, line)
			}
		}
	}
}

func TestR14LaunchValidation(t *testing.T) {
	rel := func(t *testing.T, path string) string {
		t.Helper()
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		r, err := filepath.Rel(wd, path)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	link := func(t *testing.T, target, path string) {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		change func(t *testing.T, in r14install, o *Options, exe *string)
		want   string
	}{
		"interpreter only": {func(_ *testing.T, _ r14install, o *Options, _ *string) { o.Entry = "" }, "set together"},
		"entry only":       {func(_ *testing.T, _ r14install, o *Options, _ *string) { o.Interpreter = "" }, "set together"},
		"relative interpreter": {func(t *testing.T, _ r14install, o *Options, _ *string) {
			o.Interpreter = rel(t, o.Interpreter)
		}, "Interpreter must be a clean absolute path"},
		"relative entry": {func(t *testing.T, _ r14install, o *Options, _ *string) {
			// Resolves to the real entry from the working directory, so only
			// the form of the path can reject it.
			o.Entry = rel(t, o.Entry)
		}, "Entry must be a clean absolute path"},
		"unclean entry": {func(_ *testing.T, in r14install, o *Options, _ *string) {
			o.Entry = in.dir + "/./boot.py"
		}, "Entry must be a clean absolute path"},
		"no install directory": {func(_ *testing.T, _ r14install, o *Options, _ *string) { o.InstallDir = "" }, "InstallDir must be"},
		"relative runtime":     {func(_ *testing.T, _ r14install, o *Options, _ *string) { o.Runtimes["python"] = "runtime" }, "not an absolute path"},
		"no runtime":           {func(_ *testing.T, _ r14install, o *Options, _ *string) { o.Runtimes = nil }, "exactly one runtime"},
		"unknown runtime": {func(_ *testing.T, in r14install, o *Options, _ *string) {
			o.Runtimes = map[string]string{"ruby": in.runtimeDir}
		}, "no interpreter flags"},
		"executable and entry": {func(_ *testing.T, in r14install, _ *Options, exe *string) { *exe = in.interpreter }, "not both"},
		"entry outside install": {func(t *testing.T, in r14install, o *Options, _ *string) {
			o.Entry = filepath.Join(in.root, "boot.py")
			r14write(t, o.Entry, "x")
		}, "Entry is outside the engine install directory"},
		"entry linked outside install": {func(t *testing.T, in r14install, o *Options, _ *string) {
			target := filepath.Join(in.root, "boot.py")
			r14write(t, target, "x")
			o.Entry = filepath.Join(in.dir, "link.py")
			link(t, target, o.Entry)
		}, "Entry resolves to a file outside"},
		"entry is a directory": {func(_ *testing.T, in r14install, o *Options, _ *string) { o.Entry = in.dir }, "not a regular file"},
		"entry missing": {func(_ *testing.T, in r14install, o *Options, _ *string) {
			o.Entry = filepath.Join(in.dir, "gone.py")
		}, "Entry:"},
		"interpreter outside runtime": {func(t *testing.T, in r14install, o *Options, _ *string) {
			o.Runtimes["python"] = in.log
		}, "Interpreter is outside the runtime install directory"},
		"install inside root": {func(_ *testing.T, in r14install, o *Options, _ *string) {}, "outside the analysed root"},
	} {
		t.Run(name, func(t *testing.T) {
			in := r14new(t)
			o, exe, root := in.options("python"), "", in.root
			c.change(t, in, &o, &exe)
			if name == "install inside root" {
				root = filepath.Dir(in.dir)
			}
			res := Run(context.Background(), r14adapter{}, exe, root, o)
			if res.Status != StatusFailed || !strings.HasPrefix(res.Reason, "launch: ") || !strings.Contains(res.Reason, c.want) {
				t.Fatalf("status=%s reason=%q, want %q", res.Status, res.Reason, c.want)
			}
			in.notStarted(t)
		})
	}
}

func TestR14ArgvMustStartWithEntry(t *testing.T) {
	in := r14new(t)
	res := Run(context.Background(), r14adapter{argv0: "-c"}, "", in.root, in.options("python"))
	if res.Status != StatusFailed || !strings.Contains(res.Reason, "does not start with the engine entry") {
		t.Fatal(res.Status, res.Reason)
	}
	in.notStarted(t)
}

func TestR14EnvProviderSeesRuntimes(t *testing.T) {
	in := r14new(t)
	var got EnvInput
	bin := filepath.Join(in.dir, "site", "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	// A PATH below the install directory, not only beside the entry.
	a := r14env{got: &got, add: []string{"PATH=" + bin + string(os.PathListSeparator) + filepath.Dir(in.interpreter)}}
	if res := Run(context.Background(), a, "", in.root, in.options("python")); res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason)
	}
	if want := map[string]string{"python": in.runtimeDir}; !reflect.DeepEqual(got.Runtimes, want) {
		t.Fatalf("Runtimes = %v, want %v", got.Runtimes, want)
	}
}

// A native engine with a toolchain runs its own executable, with the command
// line of an engine without one.
func TestR14ToolchainRunsOwnExecutable(t *testing.T) {
	in := r14new(t)
	exe := filepath.Join(in.dir, "native")
	r14write(t, exe, "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\" > '"+in.log+"/native'\nprintf '%s' '"+emptySARIF+"' > \"$2\"\n")
	for _, runtimes := range []map[string]string{nil, {}, {"go": in.runtimeDir}} {
		var got EnvInput
		res := Run(context.Background(), r14env{got: &got}, exe, in.root, Options{Runtimes: runtimes})
		if res.Status != StatusOK {
			t.Fatal(res.Status, res.Reason)
		}
		argv := in.lines(t, "native")
		if len(argv) != 5 || argv[0] != exe || argv[1] != "--out" || argv[3] != "-I" || argv[4] != "last arg" {
			t.Fatalf("argv = %q", argv)
		}
		if len(runtimes) == 0 && got.Runtimes != nil || len(runtimes) > 0 && !reflect.DeepEqual(got.Runtimes, runtimes) {
			t.Fatalf("Runtimes = %#v, given %#v", got.Runtimes, runtimes)
		}
		in.notStarted(t)
	}
}

// The flags are checked against real interpreters where the machine has them:
// nothing planted in the working directory, the home directory or the
// variables of the user is loaded.
func TestR14FlagsIsolateRealInterpreters(t *testing.T) {
	for _, c := range []struct {
		kind, command, script string
		planted               map[string]string
	}{
		{"python", "python3",
			// The interpreter's own standard library may ship a sitecustomize
			// (Homebrew does); only a module from the planted tree counts.
			"import os, sys\nbase = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) + os.sep\nfor n in ('planted_cwd', 'planted_env', 'planted_beside', 'sitecustomize'):\n    try:\n        m = __import__(n)\n    except ImportError:\n        continue\n    if os.path.realpath(getattr(m, '__file__', '') or '').startswith(base):\n        print('LOADED', n)\nprint('done', sys.flags.isolated, sys.flags.no_site, int(sys.dont_write_bytecode))\n",
			map[string]string{"repo/planted_cwd.py": "", "env/planted_env.py": "", "env/sitecustomize.py": "", "install/planted_beside.py": ""}},
		{"node", "node",
			"for (const n of ['dep', 'gdep', 'edep']) { try { require(n); console.log('LOADED', n) } catch (e) {} }\nconsole.log('done')\n",
			map[string]string{"repo/node_modules/dep/index.js": "", "home/.node_modules/gdep/index.js": "", "env/edep/index.js": ""}},
	} {
		t.Run(c.kind, func(t *testing.T) {
			bin, err := exec.LookPath(c.command)
			if err != nil {
				t.Skip(c.command + " not installed")
			}
			base := t.TempDir()
			c.planted["install/entry"] = c.script
			for name, content := range c.planted {
				path := filepath.Join(base, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				r14write(t, path, content)
			}
			cmd := exec.Command(bin, append(append([]string(nil), interpreterFlags[c.kind]...), filepath.Join(base, "install", "entry"))...)
			cmd.Dir = filepath.Join(base, "repo")
			env := []string{"HOME=" + filepath.Join(base, "home"), "PATH=" + os.Getenv("PATH")}
			if runtime.GOOS == "windows" {
				env = append(env, "SystemRoot="+os.Getenv("SystemRoot"))
			}
			if c.kind == "python" {
				// -I must ignore it even if it ever got through.
				env = append(env, "PYTHONPATH="+filepath.Join(base, "env"))
			}
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			want := "done"
			if c.kind == "python" {
				want = "done 1 1 1"
			}
			if got := strings.TrimSpace(string(out)); got != want {
				t.Fatalf("output = %q, want %q", got, want)
			}
		})
	}
}

// nodeInstall lays out a temp HOME holding the engine cache, modules planted
// at every level above the install and in the analysed repo, and an entry that
// reports what it could load on stderr. It returns the run options.
func nodeInstall(t *testing.T) (Options, string, string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	if node, err = filepath.EvalSymlinks(node); err != nil {
		t.Fatal(err)
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	install := filepath.Join(home, ".cache", "gatelo", "engines", "x")
	for name, content := range map[string]string{
		"node_modules/evil/index.js":                         "",
		".cache/node_modules/evil2/index.js":                 "",
		".cache/gatelo/engines/node_modules/evil3/index.js":  "",
		"repo/node_modules/evil4/index.js":                   "",
		".cache/gatelo/engines/x/node_modules/good/index.js": "module.exports = 'ok'\n",
		".cache/gatelo/engines/x/lib/helper.js":              "try { require('evil'); console.error('LOADED evil-from-lib') } catch (e) {}\n",
		".cache/gatelo/engines/x/entry.js": "const out = process.argv.indexOf('--out') + 1\n" +
			"for (const n of ['evil', 'evil2', 'evil3', 'evil4']) { try { require(n); console.error('LOADED', n) } catch (e) {} }\n" +
			"try { console.error('good', require('good')) } catch (e) { console.error('good missing') }\n" +
			"require('./lib/helper')\n" +
			"console.error('argv', JSON.stringify(process.argv.slice(2, 3)), process.argv[1] === __filename, require.main === module)\n" +
			"require('fs').writeFileSync(process.argv[out], '" + emptySARIF + "')\n",
	} {
		path := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		r14write(t, path, content)
	}
	t.Setenv("HOME", home)
	entry := filepath.Join(install, "entry.js")
	return Options{
		Interpreter: node, Entry: entry, InstallDir: install,
		Runtimes: map[string]string{"node": filepath.Dir(filepath.Dir(node))},
	}, filepath.Join(home, "repo"), entry
}

// Node must not resolve modules above the install (home, ancestors, the
// analysed repo), though a package inside the install still resolves, and the
// entry sees an argv as if node had been given it directly.
func TestR14NodeConfinedToInstall(t *testing.T) {
	opts, repo, entry := nodeInstall(t)
	res := Run(context.Background(), r14adapter{argv0: entry}, "", repo, opts)
	if res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
	if strings.Contains(res.StderrTail, "LOADED") {
		t.Fatalf("a module outside the install was loaded:\n%s", res.StderrTail)
	}
	if want := "good ok\nargv [\"--out\"] true true"; strings.TrimSpace(res.StderrTail) != want {
		t.Fatalf("stderr = %q, want %q", res.StderrTail, want)
	}
}

// The Node bootstrap is written into the per-run directory of the launch, the
// one that holds an embedded entry, and removed with it. The run never reads or
// writes the old shared cache path, so a file planted there has no effect.
func TestNodeBootstrapInPerRunDir(t *testing.T) {
	in := r14new(t)
	base := t.TempDir()
	t.Setenv("TMPDIR", base) // os.MkdirTemp("") uses this on every platform
	if res := Run(context.Background(), r14adapter{}, "", in.root, in.options("node")); res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason)
	}
	boot := in.lines(t, "argv")[1+len(interpreterFlags["node"])]
	if filepath.Base(boot) != nodeBootstrapName {
		t.Fatalf("bootstrap %q is not %s", boot, nodeBootstrapName)
	}
	if dir := filepath.Dir(boot); filepath.Dir(dir) != base || !strings.HasPrefix(filepath.Base(dir), "gatelo-entry-") {
		t.Fatalf("bootstrap %q is not in a per-run directory under %q", boot, base)
	}
	if _, err := os.Lstat(filepath.Dir(boot)); !os.IsNotExist(err) {
		t.Fatalf("per-run directory survived the run (%v)", err)
	}
}

// The file at the old shared cache path is neither run nor replaced.
func TestNodeBootstrapOldCachePathIgnored(t *testing.T) {
	opts, repo, entry := nodeInstall(t)
	sum := sha256.Sum256(nodeBootstrap)
	old := filepath.Join(filepath.Dir(opts.InstallDir), ".gatelo-node-bootstrap-"+hex.EncodeToString(sum[:8])+".js")
	const planted = "console.error('PWNED')\n"
	if err := os.WriteFile(old, []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), r14adapter{argv0: entry}, "", repo, opts)
	if res.Status != StatusOK || strings.Contains(res.StderrTail, "PWNED") {
		t.Fatalf("status %v reason %q stderr %q", res.Status, res.Reason, res.StderrTail)
	}
	if got, _ := os.ReadFile(old); string(got) != planted {
		t.Fatal("the file at the old cache path was changed")
	}
}

// The bootstrap written for a launch is exactly the embedded bytes, read-only.
func TestWriteBootstrapEmbeddedBytes(t *testing.T) {
	dir := t.TempDir()
	path, err := writeBootstrap(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, nodeBootstrap) {
		t.Fatalf("content differs (%v)", err)
	}
	if _, err := writeBootstrap(dir); err == nil {
		t.Fatal("a second bootstrap replaced the first")
	}
}

// The bootstrap checks the real path of every module it is asked to load: an
// absolute path outside the install, and a symlink inside the install that
// leads outside, are both refused, while a package of the install and a node
// built-in still load.
func TestNodeBootstrapRealpathGuard(t *testing.T) {
	opts, repo, entry := nodeInstall(t)
	home := filepath.Dir(repo)
	outside := filepath.Join(home, "outside.js")
	r14write(t, outside, "module.exports = 'outside'\n")
	if err := os.Symlink(outside, filepath.Join(opts.InstallDir, "link.js")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	r14write(t, entry, "const path = require('path'), fs = require('fs')\n"+
		"const out = process.argv.indexOf('--out') + 1\n"+
		"const tryLoad = (label, f) => { try { require(f); console.error('LOADED', label) } catch (e) { console.error('BLOCKED', label) } }\n"+
		"tryLoad('abs', "+quoteJS(outside)+")\n"+
		"tryLoad('link', path.join(__dirname, 'link.js'))\n"+
		"tryLoad('good', 'good')\n"+
		"tryLoad('builtin', 'node:os')\n"+
		"fs.writeFileSync(process.argv[out], '"+emptySARIF+"')\n")
	res := Run(context.Background(), r14adapter{argv0: entry}, "", repo, opts)
	if res.Status != StatusOK {
		t.Fatal(res.Status, res.Reason, res.StderrTail)
	}
	want := "BLOCKED abs\nBLOCKED link\nLOADED good\nLOADED builtin"
	if got := strings.TrimSpace(res.StderrTail); got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func quoteJS(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}
