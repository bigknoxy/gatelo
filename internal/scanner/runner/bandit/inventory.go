package bandit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"gatelo/internal/scanner/runner"
)

// File names inside the run's private directory.
const (
	inventoryName = "bandit-inventory.json"
	// iniName is the only configuration Bandit reads. Argv passes it with --ini
	// and Prepare writes it with no options, so no .bandit or pyproject.toml in
	// the analysed tree can change the scan.
	iniName = "empty.bandit"
	// resultName is the out path the runner gives Argv. Bandit writes its JSON there.
	resultName = "result.sarif"
)

// Skip reasons.
const (
	reasonNotebook       = "notebook"
	reasonStub           = "stub-file"
	reasonExtension      = "extension"
	reasonDefaultExclude = "bandit-default-exclude"
	reasonSymlink        = "symlink"
)

// defaultExclude is Bandit's own default exclusion list (core/constants.py,
// EXCLUDE). Argv passes it back with -x, because -x replaces the default.
var defaultExclude = []string{".svn", "CVS", ".bzr", ".hg", ".git", "__pycache__", ".tox", ".eggs", "*.egg"}

// inventory is the tree's Python files as Bandit will see them.
type inventory struct {
	Analysed []string             `json:"analysed"`
	Skipped  []runner.SkippedFile `json:"skipped"`
	// Symlinks are excluded from the Bandit run with -x: Bandit's directory
	// walk lists a symlinked file and follows it.
	Symlinks []string `json:"symlinks"`
	// IDs holds the device and inode of each analysed file where the platform
	// has them, so the file can be checked again after the run.
	IDs map[string]fileID `json:"ids,omitempty"`
}

// scan walks root without following symlinks and classifies every file.
//
// Bandit analyses only *.py files (the default include) and its default
// exclusions match by substring. Everything else that looks like Python is
// recorded as skipped, so the coverage report names it.
func scan(root string) (inventory, error) {
	var inv inventory
	active, err := activeDefaultExclusions(root)
	if err != nil {
		return inv, sanitizedError(err)
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return sanitizedError(err)
		}
		if !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return sanitizedError(err)
		}
		rel = filepath.ToSlash(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			if err := checkExcludable(rel); err != nil {
				return err
			}
			inv.Symlinks = append(inv.Symlinks, rel)
			return nil
		}
		ext := filepath.Ext(d.Name())
		switch {
		case ext == ".ipynb":
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonNotebook})
		case ext == ".pyi":
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonStub})
		case ext == ".py" || (runtime.GOOS == "windows" && strings.EqualFold(ext, ".py")):
			if excludedByDefault("./"+rel, active) {
				inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonDefaultExclude})
			} else {
				inv.Analysed = append(inv.Analysed, rel)
				if info, err := d.Info(); err == nil {
					if id, ok := identityOf(info); ok {
						if inv.IDs == nil {
							inv.IDs = map[string]fileID{}
						}
						inv.IDs[rel] = id
					}
				}
			}
		case isPythonLookAlike(ext):
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExtension})
		case ext == "":
			python, err := pythonShebang(p)
			if err != nil {
				return err
			}
			if python {
				inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExtension})
			}
		}
		return nil
	})
	if err != nil {
		return inv, sanitizedError(err)
	}
	return inv, checkSymlinkCollisions(inv)
}

// isPythonLookAlike reports a Python extension in another case, or .pyw,
// which Bandit does not analyse with an empty configuration.
func isPythonLookAlike(ext string) bool {
	switch strings.ToLower(ext) {
	case ".py", ".pyi", ".pyw", ".ipynb":
		return true
	}
	return false
}

// checkExcludable refuses a symlink name that cannot be written to Bandit's -x
// list: the list is comma-separated and its entries are globs.
func checkExcludable(rel string) error {
	if strings.ContainsAny(rel, ",\\*?[]") {
		return fmt.Errorf("symlink %q: its name cannot be excluded from Bandit", safeText(rel))
	}
	return nil
}

// checkSymlinkCollisions refuses a run where a symlink's "./name" is a
// substring of an analysed file's path. Bandit's -x matches by substring, so
// that exclusion would also drop the file and the run would fail on coverage.
func checkSymlinkCollisions(inv inventory) error {
	for _, s := range inv.Symlinks {
		for _, a := range inv.Analysed {
			if a != s && strings.Contains("./"+a, "./"+s) {
				return fmt.Errorf("symlink %q collides with analysed file %q under Bandit's exclusion matching", s, a)
			}
		}
	}
	return nil
}

// activeDefaultExclusions returns the default entries that Bandit applies as
// substrings. An entry that names a directory in root is not applied: Bandit
// turns it into a glob, which the paths it matches never satisfy.
func activeDefaultExclusions(root string) ([]string, error) {
	var active []string
	for _, e := range defaultExclude {
		info, err := os.Stat(filepath.Join(root, e))
		if err == nil && info.IsDir() {
			continue
		}
		active = append(active, e)
	}
	return active, nil
}

// excludedByDefault reports whether Bandit's default exclusion drops p, a path
// of the form "./dir/file.py".
func excludedByDefault(p string, active []string) bool {
	for _, e := range active {
		if strings.Contains(p, e) {
			return true
		}
	}
	return false
}

// pythonShebang reports whether the file's first line is a shebang naming python.
func pythonShebang(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, sanitizedError(err)
	}
	defer f.Close()
	buf := make([]byte, 256)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	line, _, _ := bytes.Cut(buf[:n], []byte("\n"))
	return bytes.HasPrefix(line, []byte("#!")) && bytes.Contains(line, []byte("python")), nil
}

// readInventory loads the inventory Prepare wrote into dir.
func readInventory(dir string) (inventory, error) {
	var inv inventory
	data, err := os.ReadFile(filepath.Join(dir, inventoryName))
	if err != nil {
		return inv, fmt.Errorf("reading the Bandit inventory: %s", safeText(err.Error()))
	}
	if err := json.Unmarshal(data, &inv); err != nil {
		return inv, fmt.Errorf("reading the Bandit inventory: %s", safeText(err.Error()))
	}
	return inv, nil
}

// symlinkEntries returns the -x entries for the symlinks in the inventory. An
// unreadable inventory is an error: a security exclusion must not be dropped.
func symlinkEntries(dir string) ([]string, error) {
	inv, err := readInventory(dir)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(inv.Symlinks))
	for _, s := range inv.Symlinks {
		out = append(out, filepath.FromSlash("./"+s))
	}
	return out, nil
}

// recheck fails when an analysed file is no longer the regular file the
// inventory recorded: gone, not regular (a symlink swapped in), or with a
// different device or inode where those were recorded.
func recheck(root string, inv inventory) error {
	for _, rel := range inv.Analysed {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return fmt.Errorf("analysed file %q changed during the run: %s", safeText(rel), safeText(err.Error()))
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("analysed file %q is no longer a regular file", safeText(rel))
		}
		if want, ok := inv.IDs[rel]; ok {
			if got, ok := identityOf(info); !ok || got != want {
				return fmt.Errorf("analysed file %q was replaced during the run", safeText(rel))
			}
		}
	}
	return nil
}

// safeText matches runner.reasonText at the adapter boundary: malformed UTF-8
// is replaced, C0/C1 and layout/format characters are removed, and long text
// is bounded before it can reach coverage or an error message.
func safeText(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) {
			return -1
		}
		return r
	}, s)
	r := []rune(s)
	if len(r) > 200 {
		r = r[:200]
	}
	return string(r)
}

func sanitizedError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(safeText(err.Error()))
}
