package runner

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// interpreterFlags are the fixed options per runtime kind, which is the name of
// the runtime in engines.lock. They keep the interpreter from loading code or
// options from the analysed tree or the user's environment; the environment
// allow-list separately drops every PYTHON* and NODE_* variable. A runtime kind
// that is not listed cannot launch a script.
//
// Python: -I ignores PYTHON* variables and leaves the user site directory, the
// working directory and the script's directory off sys.path; -S skips the site
// module, so no .pth file, sitecustomize or site-packages is loaded (an entry
// script adds the paths of its own install); -B writes no bytecode into the
// verified install.
//
// Node: --no-global-search-paths drops $HOME/.node_modules, $HOME/.node_libraries
// and the global library directory; --no-addons refuses native addons. Neither
// stops the walk up from the requiring file through every ancestor
// node_modules, and the engine cache lies under the home directory, so Node
// also starts through an embedded bootstrap (see node_bootstrap.js) that
// confines CommonJS resolution to node_modules at or below the install. The
// full command line is [node, flags, bootstrap, install directory, entry, ...].
var interpreterFlags = map[string][]string{
	"python": {"-I", "-S", "-B"},
	"node":   {"--no-addons", "--no-global-search-paths"},
}

// checkLaunch validates the shape of the launch options. It touches no files.
func checkLaunch(exe string, o Options) error {
	for _, name := range slices.Sorted(maps.Keys(o.Runtimes)) {
		if !filepath.IsAbs(o.Runtimes[name]) {
			return fmt.Errorf("the directory of runtime %q is not an absolute path", name)
		}
	}
	embedded := len(o.EntryContent) > 0
	if embedded && o.Entry != "" {
		return errors.New("launch options: Entry and EntryContent are exclusive")
	}
	if embedded != (o.EntryFile != "") {
		return errors.New("launch options: EntryContent and EntryFile must be set together")
	}
	if (o.Interpreter == "") != (o.Entry == "" && !embedded) {
		return errors.New("launch options: Interpreter and Entry must be set together")
	}
	if o.Entry == "" && !embedded {
		return nil
	}
	if embedded && (o.EntryFile != filepath.Base(o.EntryFile) || o.EntryFile == "." || o.EntryFile == ".." || strings.ContainsAny(o.EntryFile, `/\:`)) {
		return errors.New("EntryFile must be a plain file name")
	}
	if exe != "" {
		return errors.New("an engine has either an executable or an Entry, not both")
	}
	paths := []struct{ what, path string }{{"Interpreter", o.Interpreter}, {"InstallDir", o.InstallDir}}
	if !embedded {
		paths = append(paths, struct{ what, path string }{"Entry", o.Entry})
	}
	for _, p := range paths {
		// An unclean path may name another file than the one checked by name.
		if !filepath.IsAbs(p.path) || filepath.Clean(p.path) != p.path {
			return fmt.Errorf("%s must be a clean absolute path", p.what)
		}
	}
	if len(o.Runtimes) != 1 {
		return errors.New("an Entry needs exactly one runtime")
	}
	return nil
}

// interpreterLaunch checks the files of a script launch, which checkLaunch has
// accepted, and returns the interpreter flags. root is absolute, and dir is the
// per-run directory of the launch (see launchDirectory), where a Node
// bootstrap is written.
func interpreterLaunch(root string, o Options, dir string) ([]string, error) {
	var kind, runtimeDir string
	for kind, runtimeDir = range o.Runtimes { // exactly one
	}
	flags, ok := interpreterFlags[kind]
	if !ok {
		return nil, fmt.Errorf("no interpreter flags are defined for runtime %q", kind)
	}
	if len(o.EntryContent) == 0 {
		if err := installed("Entry", o.Entry, "the engine install directory", o.InstallDir); err != nil {
			return nil, err
		}
	}
	if err := installed("Interpreter", o.Interpreter, "the runtime install directory", runtimeDir); err != nil {
		return nil, err
	}
	// An install inside the analysed tree would let that tree supply modules.
	for _, d := range []string{o.InstallDir, runtimeDir} {
		inside, err := within(root, d)
		if err != nil {
			return nil, err
		}
		if inside {
			return nil, errors.New("the engine and runtime installs must lie outside the analysed root")
		}
	}
	flags = slices.Clone(flags)
	if kind == "node" {
		boot, err := writeBootstrap(dir)
		if err != nil {
			return nil, err
		}
		flags = append(flags, boot, o.InstallDir)
	}
	return flags, nil
}

// launchDirectory makes the private directory for one interpreted launch,
// outside the analysed root. An embedded entry and the Node bootstrap are
// written into it, so the interpreter opens files that only this process could
// create, in a directory only its user can enter. That relies on the OS
// temporary directory being private to the user (on Windows, the per-user
// %TEMP% ACL); the 0700 mode alone does not give that on Windows. The cleanup
// is never nil and removes the directory, even after an error.
func launchDirectory(root string) (string, func(), error) {
	made, err := os.MkdirTemp("", "gatelo-entry-*") // created 0700
	if err != nil {
		return "", func() {}, fmt.Errorf("entry directory: %w", err)
	}
	cleanup := func() { os.RemoveAll(made) }
	dir, err := filepath.Abs(made)
	if err != nil {
		return "", cleanup, fmt.Errorf("entry directory: %w", err)
	}
	inside, err := within(root, dir)
	if err != nil {
		return "", cleanup, fmt.Errorf("entry directory: %w", err)
	}
	if inside {
		return "", cleanup, errors.New("the temporary directory is inside the analysed root; set TMPDIR (TMP on Windows) outside it")
	}
	return dir, cleanup, nil
}

// writeEntry writes the embedded script of a launch into dir, a directory from
// launchDirectory, and returns its path.
func writeEntry(dir string, o Options) (string, error) {
	path := filepath.Join(dir, o.EntryFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return "", fmt.Errorf("entry: %w", err)
	}
	_, werr := f.Write(o.EntryContent)
	if err := errors.Join(werr, f.Close()); err != nil {
		return "", fmt.Errorf("entry: %w", err)
	}
	return path, nil
}

// installed requires path to be a regular file inside dir, both by name and
// after links are resolved.
func installed(what, path, where, dir string) error {
	if !contains(dir, path) {
		return fmt.Errorf("%s is outside %s", what, where)
	}
	inside, err := within(dir, path)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if !inside {
		return fmt.Errorf("%s resolves to a file outside %s", what, where)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", what)
	}
	return nil
}

// copyRuntimes keeps an adapter from changing the caller's map. No runtimes is
// a nil map.
func copyRuntimes(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return maps.Clone(m)
}
