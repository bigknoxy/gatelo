package main

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
)

// nodePlatform maps a gatelo platform to the node.js distribution file.
type nodePlatform struct {
	os, arch string
	dist     string // suffix of node-v<version>-<dist>
	archive  string // tar.gz or zip
	exe      string // executable below the archive's top directory
}

var nodePlatforms = []nodePlatform{
	{"linux", "amd64", "linux-x64.tar.gz", "tar.gz", "bin/node"},
	{"linux", "arm64", "linux-arm64.tar.gz", "tar.gz", "bin/node"},
	{"darwin", "arm64", "darwin-arm64.tar.gz", "tar.gz", "bin/node"},
	{"darwin", "amd64", "darwin-x64.tar.gz", "tar.gz", "bin/node"},
	{"windows", "amd64", "win-x64.zip", "zip", "node.exe"},
}

// npmPackage is one entry of package-lock.json's "packages" map.
type npmPackage struct {
	Version          string          `json:"version"`
	Resolved         string          `json:"resolved"`
	Integrity        string          `json:"integrity"`
	License          json.RawMessage `json:"license"`
	HasInstallScript bool            `json:"hasInstallScript"`
	Link             bool            `json:"link"`
	OS               []string        `json:"os"`
	CPU              []string        `json:"cpu"`
	Optional         bool            `json:"optional"`
}

// runESLint prints the eslint engine and the node runtime. The closure is
// read from a package-lock.json that was produced with --package-lock-only,
// so nothing was installed and no lifecycle script ran. Every tarball is
// downloaded, checked against the lock's sha512 integrity and recorded with
// its sha256. All platforms get the same closure: it is pure JavaScript.
func runESLint(lockPath, nodeVer string) error {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return err
	}
	var doc struct {
		LockfileVersion int                   `json:"lockfileVersion"`
		Packages        map[string]npmPackage `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%s: %w", lockPath, err)
	}
	if doc.LockfileVersion < 2 {
		return fmt.Errorf("%s: lockfileVersion %d, want 2 or 3", lockPath, doc.LockfileVersion)
	}
	var files []fileJSON
	for key, p := range doc.Packages {
		if key == "" {
			continue
		}
		dest, ok := strings.CutPrefix(key, "node_modules/")
		if !ok || strings.Contains(dest, "..") {
			return fmt.Errorf("unexpected package path %q", key)
		}
		switch {
		case p.Link:
			return fmt.Errorf("%s is a link", key)
		case p.HasInstallScript:
			return fmt.Errorf("%s has an install script, which gatelo never runs; refuse to pin it", key)
		case len(p.OS) > 0 || len(p.CPU) > 0:
			return fmt.Errorf("%s is platform specific; the closure must be identical on every platform", key)
		}
		u, err := url.Parse(p.Resolved)
		if err != nil || u.Scheme != "https" || u.Host != "registry.npmjs.org" {
			return fmt.Errorf("%s: unexpected tarball URL %q", key, p.Resolved)
		}
		sum, err := sha512Of(p.Integrity)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		sha, size, err := fetchSHA512(p.Resolved, sum)
		if err != nil {
			return err
		}
		files = append(files, fileJSON{p.Resolved, sha, size, "npm", dest})
	}
	if len(files) == 0 {
		return fmt.Errorf("%s: no packages", lockPath)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Dest < files[j].Dest })

	eslint := itemJSON{Name: "eslint", Version: doc.Packages["node_modules/eslint"].Version, License: "MIT", Requires: []string{"node"}}
	if eslint.Version == "" {
		return fmt.Errorf("%s: eslint is not in the closure", lockPath)
	}
	node := itemJSON{Name: "node", Version: strings.TrimPrefix(nodeVer, "v"), License: "MIT"}
	sums, err := fetchText(fmt.Sprintf("https://nodejs.org/dist/v%s/SHASUMS256.txt", node.Version))
	if err != nil {
		return err
	}
	for _, p := range nodePlatforms {
		eslint.Artifacts = append(eslint.Artifacts, artifactJSON{OS: p.os, Arch: p.arch, Kind: "file-set", Entry: "embedded:eslint-entry.cjs", Files: files})
		top := fmt.Sprintf("node-v%s-%s", node.Version, strings.TrimSuffix(strings.TrimSuffix(p.dist, ".tar.gz"), ".zip"))
		name := fmt.Sprintf("node-v%s-%s", node.Version, p.dist)
		sum, err := sumFor(sums, name)
		if err != nil {
			return err
		}
		u := fmt.Sprintf("https://nodejs.org/dist/v%s/%s", node.Version, name)
		size, err := fetchCheck(u, sum)
		if err != nil {
			return err
		}
		node.Artifacts = append(node.Artifacts, artifactJSON{OS: p.os, Arch: p.arch, URL: u, SHA256: sum, Size: size, Archive: p.archive, Executable: top + "/" + p.exe})
	}
	out := struct {
		Runtimes []itemJSON `json:"runtimes"`
		Engines  []itemJSON `json:"engines"`
	}{[]itemJSON{node}, []itemJSON{eslint}}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// sha512Of decodes an npm "sha512-<base64>" integrity string.
func sha512Of(integrity string) ([]byte, error) {
	b64, ok := strings.CutPrefix(integrity, "sha512-")
	if !ok {
		return nil, fmt.Errorf("integrity %q is not sha512", integrity)
	}
	sum, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(sum) != sha512.Size {
		return nil, fmt.Errorf("integrity %q is malformed", integrity)
	}
	return sum, nil
}
