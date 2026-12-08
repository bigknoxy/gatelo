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

// Env returns the allow-listed environment for a Go toolchain.
func Env(in runner.EnvInput, modMode string) ([]string, error) {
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
		// decision P5 pending
		"GOMODCACHE=" + filepath.Join(goPath, "pkg", "mod"),
		"PATH=" + filepath.Join(goRoot, "bin"),
		"GOROOT=" + goRoot,
	}, nil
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
