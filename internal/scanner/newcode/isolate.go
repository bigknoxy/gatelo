package newcode

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The analysed checkout may be hostile, and `git -C checkout` would read its
// .git/config with every file that includes, and act on it. -c overrides cannot
// neutralise every key or stop an include from being followed. So git never
// runs against the checkout's git directory: each Compute call writes a private
// bare repository of its own and passes it as --git-dir. From the checkout git
// gets only the object directory (GIT_OBJECT_DIRECTORY) and, for the two index
// commands, a copy of the index and the working tree. The checkout's config,
// config.worktree, info/attributes, info/grafts, info/exclude, refs and hooks
// are not read by git; this package finds the repository (repo.go) and resolves
// ref names (refs.go) itself.
//
// Remaining exposure: git follows <objects>/info/alternates, so the checkout
// can make git read objects from another directory. The object directory, the
// index and a .git file naming a git directory elsewhere are also the
// checkout's choice.

// privateRepo is the temporary directory of one Compute call:
//
//	repo/        the bare repository passed as --git-dir
//	attributes   empty attributes file
//	gitconfig    empty file used as global and system configuration
//	home/ xdg/ tmp/
type privateRepo struct {
	base string
}

func (p privateRepo) gitDir() string     { return filepath.Join(p.base, "repo") }
func (p privateRepo) attributes() string { return filepath.Join(p.base, "attributes") }
func (p privateRepo) config() string     { return filepath.Join(p.base, "gitconfig") }
func (p privateRepo) home() string       { return filepath.Join(p.base, "home") }
func (p privateRepo) xdg() string        { return filepath.Join(p.base, "xdg") }
func (p privateRepo) tmp() string        { return filepath.Join(p.base, "tmp") }

func (p privateRepo) remove() error { return os.RemoveAll(p.base) }

func checkScratchPath(path string) error {
	if strings.ContainsAny(path, "\x00\r\n") {
		return fmt.Errorf("invalid temporary directory path %q", path)
	}
	return nil
}

// newPrivateRepo creates the private directory, which must lie outside every
// directory of forbidden: inside the checkout the analysed tree could hold it,
// and `ls-files --others` would list it. hexLen selects the object format and
// shallow, if not empty, is written as the shallow file.
func newPrivateRepo(hexLen int, shallow []byte, forbidden ...string) (privateRepo, error) {
	base, err := makeScratchDir(os.TempDir(), checkScratchParent, os.MkdirTemp)
	if err != nil {
		return privateRepo{}, err
	}
	p := privateRepo{base: base}
	if err := p.populate(hexLen, shallow, forbidden); err != nil {
		return privateRepo{}, privateRepoInitError(err, func() error {
			return os.RemoveAll(base)
		})
	}
	return p, nil
}

// makeScratchDir creates a directory of mode 0700 in temp. The symlinks of
// temp are resolved once, so that the parent which check accepts is the one
// mkdirTemp gets: a link in temp that changes in between has no effect.
func makeScratchDir(temp string, check func(string) error, mkdirTemp func(dir, pattern string) (string, error)) (string, error) {
	if err := checkScratchPath(temp); err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(temp)
	if err != nil {
		return "", fmt.Errorf("temporary directory %q: %w; set TMPDIR to a private directory", temp, err)
	}
	if err := check(parent); err != nil {
		return "", err
	}
	base, err := mkdirTemp(parent, "newcode-git-*")
	if err != nil {
		return "", fmt.Errorf("newcode: private git directory: %w", err)
	}
	return base, nil
}

func privateRepoInitError(err error, cleanup func() error) error {
	return fmt.Errorf("newcode: private git directory: %w", errors.Join(err, cleanup()))
}

func (p *privateRepo) populate(hexLen int, shallow []byte, forbidden []string) error {
	abs, err := filepath.Abs(p.base)
	if err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return err
	}
	if err := checkScratchPath(real); err != nil {
		return err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return err
	}
	resolvedInfo, err := os.Lstat(real)
	if err != nil {
		return err
	}
	if err := checkScratchIdentity(abs, info, resolvedInfo); err != nil {
		return err
	}
	if err := checkScratchParent(filepath.Dir(real)); err != nil {
		return err
	}
	p.base = real
	for _, dir := range forbidden {
		inside, err := within(dir, p.base)
		if err != nil {
			return err
		}
		if inside {
			return errors.New("the temporary directory lies inside the analysed repository; set TMPDIR to a directory outside it")
		}
	}
	for _, dir := range []string{p.gitDir(), filepath.Join(p.gitDir(), "refs"), p.home(), p.xdg(), p.tmp()} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
	}
	files := map[string][]byte{
		filepath.Join(p.gitDir(), "HEAD"):   []byte("ref: refs/heads/isolated\n"),
		filepath.Join(p.gitDir(), "config"): []byte(privateConfig(hexLen, p.attributes())),
		p.attributes():                      nil,
		p.config():                          nil,
	}
	if len(shallow) > 0 {
		files[filepath.Join(p.gitDir(), "shallow")] = shallow
	}
	for name, data := range files {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func checkScratchIdentity(abs string, info, resolvedInfo os.FileInfo) error {
	if !info.IsDir() || !scratchOwned(info) || !os.SameFile(info, resolvedInfo) {
		return fmt.Errorf("temporary directory %q is not a directory owned by the current user at its resolved path", abs)
	}
	return nil
}

// within reports whether path is dir or lies below it, comparing files rather
// than names so that symlinks and case-insensitive file systems do not matter.
func within(dir, path string) (bool, error) {
	want, err := os.Stat(dir)
	if err != nil {
		return false, err
	}
	for {
		got, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		if os.SameFile(want, got) {
			return true, nil
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false, nil
		}
		path = parent
	}
}

// privateConfig is the whole configuration of the private repository. It
// repeats the keys of hardening.
func privateConfig(hexLen int, attributes string) string {
	version, extensions := "0", ""
	if hexLen == len(emptyTreeSHA256) {
		version, extensions = "1", "[extensions]\n\tobjectFormat = sha256\n"
	}
	quoted := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(attributes) + `"`
	return "[core]\n" +
		"\trepositoryformatversion = " + version + "\n" +
		"\tbare = true\n" +
		"\tuseReplaceRefs = false\n" +
		"\tcommitGraph = false\n" +
		"\tquotepath = off\n" +
		"\tfsmonitor = false\n" +
		"\tattributesFile = " + quoted + "\n" +
		"[diff]\n" +
		"\tnoprefix = false\n" +
		"\tmnemonicPrefix = false\n" +
		"\tsrcPrefix = a/\n" +
		"\tdstPrefix = b/\n" +
		"\trelative = false\n" +
		"\texternal =\n" +
		"[diff \"default\"]\n" +
		"\tbinary = false\n" +
		"[advice]\n" +
		"\tgraftFileDeprecated = false\n" +
		extensions
}

// windowsEnv are the inherited variables git needs to start on Windows:
// SystemRoot and windir locate the system DLLs and configuration (Winsock and
// the C runtime fail to initialise without SystemRoot), and SystemDrive is what
// the MSYS runtime and system paths are expanded against.
var windowsEnv = []string{"SystemRoot", "SystemDrive", "windir"}

// gitEnv returns the whole environment of git. Nothing is inherited except
// PATH (and windowsEnv on Windows): no GIT_* variable of the caller, including
// GIT_CONFIG_GLOBAL, GIT_CONFIG_SYSTEM and GIT_CONFIG_NOSYSTEM, and no HOME.
//
//	GIT_NO_REPLACE_OBJECTS=1   ignore replace refs.
//	GIT_GRAFT_FILE=<null>      no grafts, which can give any commit other parents.
//	GIT_ATTR_NOSYSTEM=1        no system attributes file.
//	GIT_OPTIONAL_LOCKS=0       no index lock to refresh stat data; we never
//	                           write to the repository.
//	GIT_TERMINAL_PROMPT=0      no credential prompts.
//	GIT_NO_LAZY_FETCH=1,       a missing object is an error, never a fetch.
//	GIT_ALLOW_PROTOCOL=
//	LC_ALL=C, LANG=C           fixed message language and sorting.
func gitEnv(p privateRepo, objects string) []string {
	env := []string{
		"LC_ALL=C",
		"LANG=C",
		"HOME=" + p.home(),
		"XDG_CONFIG_HOME=" + p.xdg(),
		"TMPDIR=" + p.tmp(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + p.config(),
		"GIT_CONFIG_SYSTEM=" + p.config(),
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_GRAFT_FILE=" + os.DevNull,
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_OBJECT_DIRECTORY=" + objects,
	}
	if path, ok := os.LookupEnv("PATH"); ok {
		env = append(env, "PATH="+path)
	}
	if runtime.GOOS == "windows" {
		// Windows looks for its temporary and profile directories here.
		env = append(env, "TEMP="+p.tmp(), "TMP="+p.tmp(), "USERPROFILE="+p.home())
		for _, key := range windowsEnv {
			if v, ok := os.LookupEnv(key); ok {
				env = append(env, key+"="+v)
			}
		}
	}
	return env
}
