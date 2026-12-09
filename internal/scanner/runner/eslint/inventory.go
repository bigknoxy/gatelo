package eslint

import (
	"encoding/json"
	"errors"
	"fmt"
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
	inventoryName = "eslint-inventory.json"
	// inputName is the staged input the entry reads from stdin.
	inputName = "eslint-input.json"
	// resultName is the out path the runner gives Argv. The entry writes ESLint's JSON there.
	resultName = "result.sarif"
)

// Skip reasons.
const (
	reasonVendored    = "vendored"
	reasonMinified    = "minified"
	reasonDeclaration = "declaration"
	reasonExtension   = "extension"
	reasonTooLarge    = "too-large"
)

// Size caps for the bytes staged for the entry. A file over maxFileBytes is
// skipped and reported; a tree over maxTotalBytes fails the run.
var (
	maxFileBytes  int64 = 4 << 20
	maxTotalBytes int64 = 256 << 20
)

// afterScan runs between the scan and the reads; tests use it to change the
// tree at the worst moment.
var afterScan func()

// extensions the entry lints, exact lowercase.
var analysedExt = map[string]bool{
	".js": true, ".cjs": true, ".mjs": true, ".jsx": true,
	".ts": true, ".tsx": true, ".mts": true, ".cts": true,
}

// inventory is the tree's JS and TS files as the entry will see them.
type inventory struct {
	Analysed []string             `json:"analysed"`
	Skipped  []runner.SkippedFile `json:"skipped"`
	// Symlinks are source-named links and DirLinks are links to directories.
	// Neither is linted; Prepare reports both as a warning.
	Symlinks []string `json:"symlinks"`
	DirLinks []string `json:"dirLinks,omitempty"`
	// IDs holds the device and inode of each analysed file where the platform
	// has them, so the file can be checked again after the run.
	IDs map[string]fileID `json:"ids,omitempty"`
}

// scan walks root without following symlinks and classifies every file.
func scan(root string) (inventory, error) {
	var inv inventory
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return sanitizedError(err)
		}
		if d.IsDir() {
			if d.Name() == ".git" && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return sanitizedError(err)
		}
		rel = filepath.ToSlash(rel)
		name := d.Name()
		ext := filepath.Ext(name)
		lower := strings.ToLower(ext)
		if d.Type()&fs.ModeSymlink != 0 {
			if analysedExt[lower] {
				inv.Symlinks = append(inv.Symlinks, rel)
			} else if st, err := os.Stat(p); err == nil && st.IsDir() {
				inv.DirLinks = append(inv.DirLinks, rel)
			}
			return nil
		}
		if !analysedExt[lower] {
			return nil
		}
		if ext != lower && runtime.GOOS != "windows" {
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reasonExtension})
			return nil
		}
		switch reason := skipReason(rel, strings.ToLower(name)); {
		case reason != "":
			inv.Skipped = append(inv.Skipped, runner.SkippedFile{Path: rel, Reason: reason})
		default:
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
		return nil
	})
	return inv, sanitizedError(err)
}

// skipReason names why a candidate file is not linted, or "" when it is.
func skipReason(rel, lowerName string) string {
	dirs := strings.Split(rel, "/")
	for _, c := range dirs[:len(dirs)-1] {
		if c == "node_modules" {
			return reasonVendored
		}
	}
	// Only the suffixes the plan lists are exempt; .d.mts, .min.cjs and the
	// like are ordinary files and are analysed.
	switch {
	case strings.HasSuffix(lowerName, ".d.ts"):
		return reasonDeclaration
	case strings.HasSuffix(lowerName, ".min.js"):
		return reasonMinified
	}
	return ""
}

// readInventory loads the inventory Prepare wrote into dir.
func readInventory(dir string) (inventory, error) {
	var inv inventory
	data, err := os.ReadFile(filepath.Join(dir, inventoryName))
	if err != nil {
		return inv, fmt.Errorf("reading the ESLint inventory: %s", safeText(err.Error()))
	}
	if err := json.Unmarshal(data, &inv); err != nil {
		return inv, fmt.Errorf("reading the ESLint inventory: %s", safeText(err.Error()))
	}
	return inv, nil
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
