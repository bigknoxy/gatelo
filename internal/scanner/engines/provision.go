package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// Install directories of the unpack methods inside a file-set install.
const (
	wheelDir  = "site"         // all wheels of a set
	npmDir    = "node_modules" // each npm tarball under node_modules/<dest>
	npmPrefix = "package"      // the directory every npm tarball member is under
)

// Provisioned describes a verified install. All paths are absolute.
type Provisioned struct {
	Version string
	// Dir is the install directory of the engine.
	Dir string
	// Exe is the executable of an archive artifact; empty for a file set.
	Exe string
	// Entry is the script of a file set that Interpreter runs; empty for an
	// archive artifact.
	Entry string
	// EntryName and EntrySHA256 name the entry and give the hex digest of its
	// bytes when it is embedded in the gatelo binary; Entry is then empty and
	// the runner writes the script from the binary for each launch (see
	// EmbeddedEntry). Both are empty when Entry is a file of the install.
	EntryName   string
	EntrySHA256 string
	// Interpreter is the executable of the required runtime; empty when the
	// engine requires none. A native engine may require a runtime too (a
	// toolchain), so launch through Interpreter only when Entry is set.
	Interpreter string
	// Runtimes maps each required runtime to its install directory.
	Runtimes map[string]string
}

// Provision installs the runtimes the named engine requires, then the engine,
// reusing verified installs. Nothing is executed. An error from a runtime means
// the engine was not downloaded.
func (m *Manager) Provision(ctx context.Context, name string) (Provisioned, error) {
	var none Provisioned
	e, a, err := m.artifact(name)
	if err != nil {
		return none, err
	}
	if a.kind() == KindFileSet && len(e.Requires) == 0 {
		return none, fmt.Errorf("engine %q: a file set needs a required runtime to run its entry", e.Name)
	}
	if name, ok := embeddedName(a.Entry); ok {
		if _, ok := lookupEmbeddedEntry(name); !ok {
			return none, fmt.Errorf("engine %q: embedded entry %q is not registered", e.Name, name)
		}
	}
	root, err := filepath.Abs(m.opts.CacheDir)
	if err != nil {
		return none, err
	}
	abs := *m
	abs.opts.CacheDir = root
	return abs.provision(ctx, e, a)
}

func (m *Manager) provision(ctx context.Context, e *Engine, a *Artifact) (Provisioned, error) {
	var none Provisioned
	p := Provisioned{Version: e.Version, Runtimes: map[string]string{}}
	// Resolve every runtime before downloading any of them.
	type need struct {
		r *Engine
		a *Artifact
	}
	var needs []need
	for _, name := range e.Requires {
		r := m.lock.Runtime(name)
		if r == nil {
			return none, fmt.Errorf("engine %q: required runtime %q is not in the lock file", e.Name, name)
		}
		ra := r.platformArtifact(m.platform)
		if ra == nil || ra.kind() != KindArchive {
			return none, fmt.Errorf("%w: runtime %q required by engine %q, platform %s", ErrUnsupportedPlatform, name, e.Name, m.platform)
		}
		needs = append(needs, need{r, ra})
	}
	for _, n := range needs {
		exe, err := m.installArchive(ctx, n.r, n.a)
		if err != nil {
			return none, fmt.Errorf("runtime %q required by engine %q: %w", n.r.Name, e.Name, err)
		}
		p.Interpreter = exe // the lock allows one required runtime
		p.Runtimes[n.r.Name] = m.installDir(n.a.SHA256)
	}
	if a.kind() == KindFileSet {
		key := setKey(a)
		entry, err := m.installSet(ctx, e, a, key)
		if err != nil {
			return none, err
		}
		p.Dir, p.Entry = m.installDir(key), entry
		if name, ok := embeddedName(a.Entry); ok {
			re, ok := lookupEmbeddedEntry(name)
			if !ok {
				return none, fmt.Errorf("engine %q: embedded entry %q is not registered", e.Name, name)
			}
			p.EntryName, p.EntrySHA256 = name, re.digest
		}
		return p, nil
	}
	exe, err := m.installArchive(ctx, e, a)
	if err != nil {
		return none, err
	}
	p.Dir, p.Exe = m.installDir(a.SHA256), exe
	return p, nil
}

func (m *Manager) installDir(key string) string {
	return filepath.Join(m.opts.CacheDir, "engines", key)
}

// sortedFiles returns the files of a set ordered by Dest, which is unique, so
// neither the key nor the install depends on the order in the lock.
func sortedFiles(a *Artifact) []SetFile {
	files := append([]SetFile(nil), a.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Dest < files[j].Dest })
	return files
}

// setKey is the install key of a file set: SHA-256 over the kind and the
// (dest, sha256, unpack) triples ordered by dest. JSON keeps the fields apart.
func setKey(a *Artifact) string {
	triples := [][3]string{}
	for _, f := range sortedFiles(a) {
		triples = append(triples, [3]string{f.Dest, f.SHA256, f.Unpack})
	}
	data, _ := json.Marshal([]any{KindFileSet, triples}) // strings only: cannot fail
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// setAnchor is the file named as the executable in the manifest of a set. It
// depends only on what setKey covers, not on Entry, so engines that differ only
// in their entry share one install without invalidating it for each other. The
// lock guarantees a verbatim file: the entry is one, unless it is embedded, which
// gives the empty anchor when the set has no such file.
func setAnchor(a *Artifact) string {
	for _, f := range sortedFiles(a) {
		if f.Unpack == UnpackNone {
			return f.Dest
		}
	}
	if _, embedded := embeddedName(a.Entry); embedded {
		return "" // writeManifest then names the first file
	}
	return a.Entry
}

// installSet installs a file set into engines/<key> and returns the path of its
// entry. An existing tree is reused only if every file in it matches the
// completion manifest. The whole set is built in a staging directory, so a
// failure on any file leaves no install.
func (m *Manager) installSet(ctx context.Context, e *Engine, a *Artifact, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := m.ensureCacheDirs(); err != nil {
		return "", err
	}
	unlock, err := m.acquire(ctx, key)
	if err != nil {
		return "", err
	}
	defer unlock()

	dir := m.installDir(key)
	entry := filepath.Join(dir, filepath.FromSlash(a.Entry))
	if _, embedded := embeddedName(a.Entry); embedded {
		entry = "" // the script is written by the runner at launch
	}
	if _, err := os.Lstat(dir); err == nil {
		if verifySetTree(dir, key, setAnchor(a)) == nil {
			return entry, nil
		}
		if err := os.RemoveAll(dir); err != nil {
			return "", fmt.Errorf("discard untrusted extracted tree: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}

	stage, err := os.MkdirTemp(filepath.Join(m.opts.CacheDir, "tmp"), "x-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o755); err != nil {
		return "", err
	}
	// One extractor, so the byte and entry caps cover the whole set.
	x := newExtractor(stage, m.opts.MaxExtractBytes, m.opts.MaxEntries)
	// Names that differ only by case would clash on macOS and Windows, so the
	// whole set is refused wherever it is installed.
	x.fold = newFoldSet()
	for _, f := range sortedFiles(a) {
		if err := m.installFile(ctx, e, f, x, dir); err != nil {
			return "", fmt.Errorf("engine %q: file %s: %w", e.Name, clip(f.Dest), err)
		}
	}
	if err := writeManifest(stage, key, setAnchor(a)); err != nil {
		return "", err
	}
	if err := os.Rename(stage, dir); err != nil {
		return "", err
	}
	return entry, syncDir(filepath.Dir(dir))
}

// installFile fetches one file of a set into archives/<sha256>, verifies its
// size and digest and installs it from the descriptor that was hashed.
func (m *Manager) installFile(ctx context.Context, e *Engine, f SetFile, x *extractor, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pin := &Artifact{URL: f.URL, SHA256: f.SHA256, Size: f.Size}
	// Sets may share a file, so the cache entry has its own lock.
	unlock, err := m.acquire(ctx, f.SHA256)
	if err != nil {
		return err
	}
	src, err := m.verifiedArchive(ctx, e, pin, filepath.Join(m.opts.CacheDir, "archives", f.SHA256), dir)
	unlock()
	if err != nil {
		return err
	}
	defer src.Close()

	switch f.Unpack {
	case UnpackNone:
		if err := x.count(); err != nil {
			return err
		}
		return x.file(f.Dest, false, f.Size, src)
	case UnpackWheel:
		return x.within(wheelDir, func(w *extractor) error { return extractZip(src, f.Size, w) })
	case UnpackNPM:
		return x.within(npmDir+"/"+f.Dest, func(n *extractor) error {
			n.strip = npmPrefix
			return extractTarGz(src, n)
		})
	}
	return fmt.Errorf("unknown unpack method %q", f.Unpack)
}
