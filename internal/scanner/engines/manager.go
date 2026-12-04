package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// Typed errors.
var (
	ErrEngineNotFound      = errors.New("engine not in lock file")
	ErrUnsupportedPlatform = errors.New("engine has no artifact for this platform")
	ErrTooLarge            = errors.New("download exceeds size declared in lock file")
	ErrDownload            = errors.New("download failed")
	// ErrUnsafeCache means the cache location or a cached archive cannot be
	// trusted (symlink, wrong owner, group/world-writable, not a regular file).
	ErrUnsafeCache = errors.New("unsafe cache")
	// ErrFileSet means Ensure was asked for a file-set artifact, which has no
	// single executable; use Provision.
	ErrFileSet = errors.New("engine artifact is a file set")
)

// ChecksumError reports a SHA-256 mismatch.
type ChecksumError struct {
	Engine    string
	Want, Got string
}

func (e *ChecksumError) Error() string {
	return fmt.Sprintf("engine %q: sha256 mismatch: want %s, got %s", e.Engine, e.Want, e.Got)
}

// Default extraction caps.
const (
	DefaultMaxExtractBytes int64 = 1 << 30
	DefaultMaxEntries            = 10000
)

// Options configures a Manager.
type Options struct {
	CacheDir string
	// Platform overrides runtime.GOOS/runtime.GOARCH as "os/arch" (tests).
	Platform string
	// HTTPClient is used for downloads; its CheckRedirect is replaced by a
	// scheme-enforcing one on a private copy.
	HTTPClient *http.Client
	// AllowInsecureLoopback permits http:// to 127.0.0.1/localhost (tests).
	AllowInsecureLoopback bool
	MaxExtractBytes       int64
	MaxEntries            int
}

// Manager provisions verified engine installs. It never runs them.
type Manager struct {
	lock     *Lock
	opts     Options
	platform string
	client   *http.Client
}

// procLocks maps a lock path to a 1-slot channel semaphore, so waiting for
// another goroutine in this process honours ctx (flock is per open file, and
// a mutex would not).
var procLocks sync.Map

func unsafeCache(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsafeCache, fmt.Sprintf(format, a...))
}

// New creates a Manager over a parsed lock.
func New(lock *Lock, opts Options) (*Manager, error) {
	if opts.CacheDir == "" {
		return nil, errors.New("engines: CacheDir required")
	}
	if opts.MaxExtractBytes <= 0 {
		opts.MaxExtractBytes = DefaultMaxExtractBytes
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if err := checkExtractCap("engine", lock.Engines, opts.MaxExtractBytes); err != nil {
		return nil, err
	}
	if err := checkExtractCap("runtime", lock.Runtimes, opts.MaxExtractBytes); err != nil {
		return nil, err
	}
	plat := opts.Platform
	if plat == "" {
		plat = runtime.GOOS + "/" + runtime.GOARCH
	}
	var c http.Client
	if opts.HTTPClient != nil {
		c = *opts.HTTPClient
	} else {
		c.Timeout = 10 * time.Minute
	}
	allow := opts.AllowInsecureLoopback
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return checkScheme(req.URL, allow)
	}
	return &Manager{lock: lock, opts: opts, platform: plat, client: &c}, nil
}

// checkExtractCap refuses a lock that pins more verbatim bytes than may be
// extracted, so it fails before any download. The unpacked size of an archive
// is not in the lock and is only capped during extraction.
func checkExtractCap(what string, list []Engine, limit int64) error {
	for _, e := range list {
		for _, a := range e.Artifacts {
			if a.Archive == ArchiveNone && a.Size > limit {
				return fmt.Errorf("engines: %s %q: size %d exceeds MaxExtractBytes %d", what, e.Name, a.Size, limit)
			}
			var plain int64
			for _, f := range a.Files {
				if f.Unpack == UnpackNone {
					plain += f.Size
				}
			}
			if plain > limit {
				return fmt.Errorf("engines: %s %q: unpack %q files of the file set total %d bytes, exceeding MaxExtractBytes %d",
					what, e.Name, UnpackNone, plain, limit)
			}
		}
	}
	return nil
}

func (m *Manager) artifact(name string) (*Engine, *Artifact, error) {
	e := m.lock.Engine(name)
	if e == nil {
		return nil, nil, fmt.Errorf("%w: %q", ErrEngineNotFound, name)
	}
	if a := e.platformArtifact(m.platform); a != nil {
		return e, a, nil
	}
	return nil, nil, fmt.Errorf("%w: engine %q, platform %s", ErrUnsupportedPlatform, name, m.platform)
}

// ensureCacheDirs creates the cache root and subdirectories 0700 if absent
// and refuses any that is unsafe (see checkCacheDir).
func (m *Manager) ensureCacheDirs() error {
	root := m.opts.CacheDir
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := checkCacheDir(root); err != nil {
		return err
	}
	for _, d := range []string{"archives", "engines", "tmp", "locks"} {
		p := filepath.Join(root, d)
		if err := os.Mkdir(p, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := checkCacheDir(p); err != nil {
			return err
		}
	}
	return nil
}

// Ensure returns the path of the verified executable for the named engine,
// downloading and extracting it if needed. The cached archive is opened once
// (no symlink following), hashed through that descriptor, and extracted from
// the same descriptor, so what was hashed is what is extracted. A mismatching
// cache entry is discarded and re-downloaded. An existing extracted tree is
// used only if it matches its completion manifest.
//
// Ensure handles archive artifacts only and ignores Engine.Requires; a file set
// is ErrFileSet. Provision handles both.
func (m *Manager) Ensure(ctx context.Context, name string) (string, error) {
	e, a, err := m.artifact(name)
	if err != nil {
		return "", err
	}
	if a.kind() == KindFileSet {
		return "", fmt.Errorf("%w: engine %q, platform %s: Ensure cannot install it, use Provision", ErrFileSet, name, m.platform)
	}
	return m.installArchive(ctx, e, a)
}

// installArchive installs an archive artifact of an engine or runtime and
// returns the path of its verified executable.
func (m *Manager) installArchive(ctx context.Context, e *Engine, a *Artifact) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := m.ensureCacheDirs(); err != nil {
		return "", err
	}
	unlock, err := m.acquire(ctx, a.SHA256)
	if err != nil {
		return "", err
	}
	defer unlock()

	archivePath := filepath.Join(m.opts.CacheDir, "archives", a.SHA256)
	extractDir := filepath.Join(m.opts.CacheDir, "engines", a.SHA256)
	exeRel := a.Executable
	if a.Archive != ArchiveNone {
		exeRel, _ = cleanArchivePath(a.Executable)
	}
	exePath := filepath.Join(extractDir, filepath.FromSlash(exeRel))

	f, err := m.verifiedArchive(ctx, e, a, archivePath, extractDir)
	if err != nil {
		return "", err
	}
	defer f.Close()

	if _, err := os.Lstat(extractDir); err == nil {
		if verr := verifyTree(extractDir, a.SHA256, exeRel); verr == nil {
			return exePath, nil
		}
		if err := os.RemoveAll(extractDir); err != nil {
			return "", fmt.Errorf("discard untrusted extracted tree: %w", err)
		}
	}
	if err := m.extract(a, f, extractDir, exeRel); err != nil {
		return "", fmt.Errorf("engine %q: %w", e.Name, err)
	}
	return exePath, nil
}

// verifiedArchive returns an open, regular-file descriptor positioned at 0
// whose contents hash to a.SHA256, downloading if needed.
func (m *Manager) verifiedArchive(ctx context.Context, e *Engine, a *Artifact, archivePath, extractDir string) (*os.File, error) {
	downloaded := false
	for {
		f, err := openNoFollow(archivePath)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if downloaded {
				return nil, fmt.Errorf("%w: archive vanished after download", ErrUnsafeCache)
			}
			os.RemoveAll(extractDir)
			if err := m.download(ctx, e, a, archivePath); err != nil {
				return nil, err
			}
			downloaded = true
			continue
		case err != nil:
			return nil, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			f.Close()
			return nil, unsafeCache("cached archive %s is not a regular file", archivePath)
		}
		ok := fi.Size() == a.Size
		if ok {
			h := sha256.New()
			if _, err := io.Copy(h, f); err != nil {
				f.Close()
				return nil, err
			}
			ok = hex.EncodeToString(h.Sum(nil)) == a.SHA256
		}
		if ok {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				f.Close()
				return nil, err
			}
			return f, nil
		}
		f.Close()
		if downloaded {
			return nil, unsafeCache("archive %s changed after download", archivePath)
		}
		// Corrupt or tampered cache entry: discard, never use.
		os.RemoveAll(extractDir)
		if err := os.Remove(archivePath); err != nil {
			return nil, fmt.Errorf("discard corrupt cache entry: %w", err)
		}
	}
}

func (m *Manager) download(ctx context.Context, e *Engine, a *Artifact, final string) error {
	u, err := url.Parse(a.URL)
	if err != nil {
		return err
	}
	if err := checkScheme(u, m.opts.AllowInsecureLoopback); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: engine %q: HTTP %d", ErrDownload, e.Name, resp.StatusCode)
	}
	if resp.ContentLength > a.Size {
		return fmt.Errorf("%w: engine %q: Content-Length %d > %d", ErrTooLarge, e.Name, resp.ContentLength, a.Size)
	}
	tmp, err := os.CreateTemp(filepath.Join(m.opts.CacheDir, "tmp"), "dl-*") // 0600
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, a.Size+1))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	if n > a.Size {
		return fmt.Errorf("%w: engine %q: more than %d bytes", ErrTooLarge, e.Name, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		return &ChecksumError{Engine: e.Name, Want: a.SHA256, Got: got}
	}
	if n != a.Size {
		return fmt.Errorf("%w: engine %q: size %d, lock says %d", ErrDownload, e.Name, n, a.Size)
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, final); err != nil {
		return err
	}
	ok = true
	return syncDir(filepath.Dir(final))
}

// extract unpacks the already hash-verified archive descriptor into a staging
// directory, writes the completion manifest last, then renames into place.
func (m *Manager) extract(a *Artifact, src *os.File, extractDir, exeRel string) error {
	stage, err := os.MkdirTemp(filepath.Join(m.opts.CacheDir, "tmp"), "x-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o755); err != nil {
		return err
	}
	x := newExtractor(stage, m.opts.MaxExtractBytes, m.opts.MaxEntries)
	switch a.Archive {
	case ArchiveNone:
		err = x.file(exeRel, true, a.Size, src)
	case ArchiveTarGz:
		err = extractTarGz(src, x)
	case ArchiveZip:
		err = extractZip(src, a.Size, x)
	}
	if err != nil {
		return err
	}
	exe := filepath.Join(stage, filepath.FromSlash(exeRel))
	fi, err := os.Lstat(exe)
	if err != nil {
		return fmt.Errorf("executable %q not found in archive: %w", exeRel, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: executable %q is not a regular file", ErrUnsafeArchive, exeRel)
	}
	if err := os.Chmod(exe, 0o755); err != nil {
		return err
	}
	if err := writeManifest(stage, a.SHA256, exeRel); err != nil {
		return err
	}
	if err := os.Rename(stage, extractDir); err != nil {
		return err
	}
	return syncDir(filepath.Dir(extractDir))
}

func hashFile(p string) (string, error) {
	s, _, err := hashPath(p)
	return s, err
}

// acquire takes an in-process semaphore plus a cross-process advisory file
// lock (flock / LockFileEx) keyed by artifact digest. Both waits honour ctx.
// The lock file is never deleted; the OS drops the lock when the holder dies,
// so there is no stale-lock logic.
func (m *Manager) acquire(ctx context.Context, sha string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lp := filepath.Join(m.opts.CacheDir, "locks", sha+".lock")
	v, _ := procLocks.LoadOrStore(lp, make(chan struct{}, 1))
	sem := v.(chan struct{})
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	lf, err := openLockFile(lp)
	if err != nil {
		<-sem
		return nil, err
	}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		ok, err := tryLock(lf)
		if err != nil {
			lf.Close()
			<-sem
			return nil, err
		}
		if ok {
			return func() { unlock(lf); lf.Close(); <-sem }, nil
		}
		select {
		case <-ctx.Done():
			lf.Close()
			<-sem
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
}
