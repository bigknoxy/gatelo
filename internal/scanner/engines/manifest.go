package engines

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// manifestName is the completion manifest written as the very last step
// inside a staged tree. It is reserved: an archive entry with this name is
// refused.
const manifestName = ".engine-manifest.json"

const (
	manifestVersion  = 1
	maxManifestBytes = 64 << 20
)

type manifestEntry struct {
	Path   string `json:"path"`
	Type   string `json:"type"` // file | dir | symlink
	Mode   uint32 `json:"mode"` // permission bits only
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"`
}

type manifest struct {
	Version    int             `json:"version"`
	Archive    string          `json:"archive"`
	Executable string          `json:"executable"`
	Entries    []manifestEntry `json:"entries"`
}

func readManifest(dir string) (*manifest, error) {
	f, err := os.Open(filepath.Join(dir, manifestName))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxManifestBytes {
		return nil, errors.New("manifest is not a regular file of sane size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("manifest: trailing data")
	}
	if m.Version != manifestVersion {
		return nil, fmt.Errorf("manifest: unsupported version %d", m.Version)
	}
	return &m, nil
}

func hashPath(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// writeManifest walks the fully extracted stage, records every entry, fsyncs
// directories and writes the manifest last. Files were already fsynced by the
// extractor.
func writeManifest(stage, archiveSHA, exeRel string) error {
	m := manifest{Version: manifestVersion, Archive: archiveSHA, Executable: exeRel, Entries: []manifestEntry{}}
	var dirs []string
	err := filepath.WalkDir(stage, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == stage {
			dirs = append(dirs, p)
			return nil
		}
		rel, err := filepath.Rel(stage, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		e := manifestEntry{Path: rel, Mode: uint32(fi.Mode().Perm())}
		switch {
		case fi.IsDir():
			e.Type = "dir"
			dirs = append(dirs, p)
		case fi.Mode()&os.ModeSymlink != 0:
			e.Type = "symlink"
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			e.Target = t
		case fi.Mode().IsRegular():
			e.Type = "file"
			sum, n, err := hashPath(p)
			if err != nil {
				return err
			}
			e.Size, e.SHA256 = n, sum
		default:
			return unsafe("%q is not a regular file, directory or symlink", rel)
		}
		m.Entries = append(m.Entries, e)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(m.Entries, func(i, j int) bool { return m.Entries[i].Path < m.Entries[j].Path })
	if exeRel == "" {
		// No anchor was given (a set of wheels and packages only): the first
		// file stands for the tree, which every file is hashed against anyway.
		for _, e := range m.Entries {
			if e.Type == "file" {
				m.Executable = e.Path
				break
			}
		}
		if m.Executable == "" {
			return errors.New("manifest: the tree holds no file")
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := syncDir(dirs[i]); err != nil {
			return err
		}
	}
	data, err := json.Marshal(&m)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(stage, manifestName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	return syncDir(stage)
}

// verifyTree reports nil only if dir holds a valid manifest for this archive
// and executable, the tree matches it (no extra entries; type, size, mode and
// symlink target of every entry) and the executable's digest matches.
func verifyTree(dir, archiveSHA, exeRel string) error {
	return checkTree(dir, archiveSHA, exeRel, false)
}

// verifySetTree is verifyTree for a file-set install: the digest of every file
// must match too. anchor is setAnchor of the artifact.
func verifySetTree(dir, key, anchor string) error {
	return checkTree(dir, key, anchor, true)
}

func checkTree(dir, archiveSHA, exeRel string, hashAll bool) error {
	m, err := readManifest(dir)
	if err != nil {
		return err
	}
	if exeRel == "" && m.Executable != "" {
		exeRel = m.Executable // anchor chosen by writeManifest; the entries below must list it
	}
	if m.Archive != archiveSHA || m.Executable != exeRel {
		return errors.New("manifest is for a different archive or executable")
	}
	want := make(map[string]manifestEntry, len(m.Entries))
	for _, e := range m.Entries {
		if _, dup := want[e.Path]; dup {
			return fmt.Errorf("manifest: duplicate entry %q", e.Path)
		}
		want[e.Path] = e
	}
	exe, ok := want[exeRel]
	if !ok || exe.Type != "file" {
		return errors.New("manifest does not list the executable as a file")
	}
	seen := 0
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == manifestName {
			return nil
		}
		e, ok := want[rel]
		if !ok {
			return fmt.Errorf("unexpected entry %q", rel)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if uint32(fi.Mode().Perm()) != e.Mode {
			return fmt.Errorf("%q: mode changed", rel)
		}
		switch e.Type {
		case "dir":
			if !fi.IsDir() {
				return fmt.Errorf("%q: not a directory", rel)
			}
		case "symlink":
			t, err := os.Readlink(p)
			if fi.Mode()&os.ModeSymlink == 0 || err != nil || t != e.Target {
				return fmt.Errorf("%q: symlink changed", rel)
			}
		case "file":
			if !fi.Mode().IsRegular() || fi.Size() != e.Size {
				return fmt.Errorf("%q: file changed", rel)
			}
			if hashAll {
				sum, _, err := hashPath(p)
				if err != nil {
					return err
				}
				if sum != e.SHA256 {
					return fmt.Errorf("%q: digest does not match manifest", rel)
				}
			}
		default:
			return fmt.Errorf("manifest: bad type %q", e.Type)
		}
		seen++
		return nil
	})
	if err != nil {
		return err
	}
	if seen != len(want) {
		return errors.New("tree is missing manifest entries")
	}
	got, _, err := hashPath(filepath.Join(dir, filepath.FromSlash(exeRel)))
	if err != nil {
		return err
	}
	if got != exe.SHA256 {
		return errors.New("executable digest does not match manifest")
	}
	return nil
}
