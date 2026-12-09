// Package goenv constructs a hermetic environment for Go based engines.
package goenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gatelo/internal/scanner/runner"
)

// hasUnsafePathChars reports whether p contains a list separator, NUL, CR or LF.
// A list separator would make PATH or GOPATH read as several entries.
func hasUnsafePathChars(p string) bool {
	return strings.ContainsAny(p, string(filepath.ListSeparator)+"\x00\r\n")
}

// Env returns the allow-listed environment for a Go toolchain. The runtime
// directory is where the engines.lock archive was extracted; the toolchain is
// in its go/ subdirectory (executable go/bin/go), which becomes GOROOT. When modCache
// is non-empty it must be an absolute, clean, separator-free path and becomes
// GOMODCACHE; otherwise GOMODCACHE defaults inside in.Dir.
func Env(in runner.EnvInput, modMode, modCache string) ([]string, error) {
	if in.Dir == "" || !filepath.IsAbs(in.Dir) {
		return nil, fmt.Errorf("goenv: Go environment directory must be absolute")
	}
	if hasUnsafePathChars(in.Dir) {
		return nil, fmt.Errorf("goenv: Go environment directory contains a list separator, NUL or newline")
	}
	goRoot, ok := in.Runtimes["go"]
	if !ok || goRoot == "" || !filepath.IsAbs(goRoot) {
		return nil, fmt.Errorf("goenv: Go runtime directory must be present and absolute")
	}
	if hasUnsafePathChars(goRoot) {
		return nil, fmt.Errorf("goenv: Go runtime directory contains a list separator, NUL or newline")
	}
	if filepath.Clean(goRoot) != goRoot {
		return nil, fmt.Errorf("goenv: Go runtime directory must be clean")
	}
	if modMode != "readonly" && modMode != "vendor" {
		return nil, fmt.Errorf("invalid Go module mode %q", modMode)
	}

	var modCacheDir string
	if modCache == "" {
		modCacheDir = filepath.Join(in.Dir, "gopath", "pkg", "mod")
	} else {
		if !filepath.IsAbs(modCache) {
			return nil, fmt.Errorf("goenv: GOMODCACHE must be absolute: %q", modCache)
		}
		if filepath.Clean(modCache) != modCache {
			return nil, fmt.Errorf("goenv: GOMODCACHE must be clean: %q", modCache)
		}
		if hasUnsafePathChars(modCache) {
			return nil, fmt.Errorf("goenv: GOMODCACHE contains a list separator, NUL or newline: %q", modCache)
		}
		modCacheDir = modCache
	}

	// The archive extracts under go/, so the toolchain root is runtime/go.
	goHome := filepath.Join(goRoot, "go")
	goPath := filepath.Join(in.Dir, "gopath")
	return []string{
		"GOTOOLCHAIN=local",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GOVCS=*:off",
		"GOENV=off",
		"GOWORK=off",
		"GOTELEMETRY=off",
		"CGO_ENABLED=0",
		"GOFLAGS=-mod=" + modMode,
		"GOCACHE=" + filepath.Join(in.Dir, "gocache"),
		"GOPATH=" + goPath,
		"GOMODCACHE=" + modCacheDir,
		"HOME=" + filepath.Join(in.Dir, "home"),
		"XDG_CACHE_HOME=" + filepath.Join(in.Dir, "xdgcache"),
		"LocalAppData=" + filepath.Join(in.Dir, "localappdata"),
		"AppData=" + filepath.Join(in.Dir, "appdata"),
		"PATH=" + filepath.Join(goHome, "bin"),
		"GOROOT=" + goHome,
	}, nil
}

// ModCache resolves GATELO_GOMODCACHE into a safe external module cache
// directory. When the variable is unset or empty it returns ("", nil). A non
// empty value must be an absolute, clean, separator-free path that exists and
// is a directory, and must not resolve (following symlinks) inside root, the
// scanned tree. On success the value is returned unchanged.
func ModCache(root string) (string, error) {
	v := os.Getenv("GATELO_GOMODCACHE")
	if v == "" {
		return "", nil
	}
	if !filepath.IsAbs(v) {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE must be absolute: %q", v)
	}
	if filepath.Clean(v) != v {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE must be clean: %q", v)
	}
	if hasUnsafePathChars(v) {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE contains a list separator, NUL or newline: %q", v)
	}
	info, err := statDir(v)
	if err != nil {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE must exist and be a directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE must be a directory: %q", v)
	}
	if under(root, v) {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE is inside the scanned tree: %q", v)
	}
	resRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE could not resolve root: %w", err)
	}
	resVal, err := filepath.EvalSymlinks(v)
	if err != nil {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE could not resolve path: %w", err)
	}
	if under(resRoot, resVal) {
		return "", fmt.Errorf("goenv: GATELO_GOMODCACHE is inside the scanned tree: %q", v)
	}
	return v, nil
}

// under reports whether child is equal to or located inside parent, comparing
// the two paths without resolving symlinks.
func under(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ModMode selects vendor mode only when root/vendor is a real directory
// (not a symlink) and vendor/modules.txt is a regular file (not a symlink).
// Anything else, including a missing vendor, selects readonly.
func ModMode(root string) (string, error) {
	vendor := filepath.Join(root, "vendor")
	info, err := os.Lstat(vendor)
	if err != nil {
		if os.IsNotExist(err) {
			return "readonly", nil
		}
		return "", err
	}
	if !info.Mode().IsDir() {
		return "readonly", nil
	}
	info, err = os.Lstat(filepath.Join(vendor, "modules.txt"))
	if err != nil {
		if os.IsNotExist(err) {
			return "readonly", nil
		}
		return "", err
	}
	if info.Mode().IsRegular() {
		return "vendor", nil
	}
	return "readonly", nil
}

// statDir resolves dir's symlinks, then stats the result through an os.Root
// opened on its parent.
func statDir(dir string) (os.FileInfo, error) {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.Stat(filepath.Base(dir))
}
