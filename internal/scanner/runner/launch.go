package runner

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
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
	if (o.Interpreter == "") != (o.Entry == "") {
		return errors.New("launch options: Interpreter and Entry must be set together")
	}
	if o.Entry == "" {
		return nil
	}
	if exe != "" {
		return errors.New("an engine has either an executable or an Entry, not both")
	}
	for _, p := range []struct{ what, path string }{
		{"Interpreter", o.Interpreter}, {"Entry", o.Entry}, {"InstallDir", o.InstallDir},
	} {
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
// accepted, and returns the interpreter flags. root is absolute.
func interpreterLaunch(root string, o Options) ([]string, error) {
	var kind, runtimeDir string
	for kind, runtimeDir = range o.Runtimes { // exactly one
	}
	flags, ok := interpreterFlags[kind]
	if !ok {
		return nil, fmt.Errorf("no interpreter flags are defined for runtime %q", kind)
	}
	if err := installed("Entry", o.Entry, "the engine install directory", o.InstallDir); err != nil {
		return nil, err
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
		boot, err := ensureBootstrap(o.InstallDir)
		if err != nil {
			return nil, err
		}
		flags = append(flags, boot, o.InstallDir)
	}
	return flags, nil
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
