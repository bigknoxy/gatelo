// Command lockgen prints the engines.lock fragment for the bandit engine and
// the python runtime it requires, or with -engine eslint for the eslint engine
// and the node runtime. It is a maintainer tool, run on a version bump:
//
//	go run ./scripts/lockgen > fragment.json
//	go run ./scripts/lockgen -engine eslint > fragment.json
//
// The eslint closure is scripts/lockgen/eslint/package-lock.json, resolved
// with --package-lock-only so no package was installed and no script ran.
// Every tarball is checked against the lock's sha512 integrity.
//
// Wheels come from scripts/lockgen/bandit.requirements.txt: exact == pins, each
// with the sha256 of every wheel to install (all platforms), and no sdist. The
// PyPI JSON API maps each hash to its files.pythonhosted.org URL; every wheel is
// downloaded and checked against the requirements hash, and its size recorded.
// The python runtime is a python-build-standalone install_only_stripped archive
// checked against the release's SHA256SUMS. Nothing is taken on trust and
// nothing is invented: a mismatch, a missing wheel or an ambiguous wheel for a
// platform is an error.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

type platform struct {
	os, arch string
	pbs      string // python-build-standalone target triple
	exe      string // python executable inside the archive
	match    func(tag string) bool
}

var platforms = []platform{
	{"linux", "amd64", "x86_64-unknown-linux-gnu", "python/bin/python3.13", func(t string) bool { return strings.Contains(t, "manylinux") && strings.Contains(t, "x86_64") }},
	{"linux", "arm64", "aarch64-unknown-linux-gnu", "python/bin/python3.13", func(t string) bool { return strings.Contains(t, "manylinux") && strings.Contains(t, "aarch64") }},
	{"darwin", "arm64", "aarch64-apple-darwin", "python/bin/python3.13", func(t string) bool { return strings.HasPrefix(t, "macosx_") && strings.HasSuffix(t, "_arm64") }},
	{"darwin", "amd64", "x86_64-apple-darwin", "python/bin/python3.13", func(t string) bool { return strings.HasPrefix(t, "macosx_") && strings.HasSuffix(t, "_x86_64") }},
	{"windows", "amd64", "x86_64-pc-windows-msvc", "python/python.exe", func(t string) bool { return t == "win_amd64" }},
}

type req struct {
	name, version string
	windowsOnly   bool
	hashes        []string
}

type fileJSON struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Unpack string `json:"unpack"`
	Dest   string `json:"dest"`
}

type artifactJSON struct {
	OS         string     `json:"os"`
	Arch       string     `json:"arch"`
	Kind       string     `json:"kind,omitempty"`
	Entry      string     `json:"entry,omitempty"`
	Files      []fileJSON `json:"files,omitempty"`
	URL        string     `json:"url,omitempty"`
	SHA256     string     `json:"sha256,omitempty"`
	Size       int64      `json:"size,omitempty"`
	Archive    string     `json:"archive,omitempty"`
	Executable string     `json:"executable,omitempty"`
}

type itemJSON struct {
	Name      string         `json:"name"`
	Version   string         `json:"version"`
	License   string         `json:"license"`
	Requires  []string       `json:"requires,omitempty"`
	Artifacts []artifactJSON `json:"artifacts"`
}

var (
	reHash = regexp.MustCompile(`--hash=sha256:([0-9a-f]{64})`)
	reReq  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.!+_-]*)\s*(;\s*sys_platform == "win32")?`)
	client = &http.Client{Timeout: 10 * time.Minute}
)

func main() {
	reqFile := flag.String("requirements", "scripts/lockgen/bandit.requirements.txt", "requirements file")
	pbsTag := flag.String("pbs-tag", "20261208", "python-build-standalone release tag")
	pyVer := flag.String("python", "3.13.18", "CPython version in that release")
	engine := flag.String("engine", "bandit", "engine to generate: bandit or eslint")
	npmLock := flag.String("npm-lock", "scripts/lockgen/eslint/package-lock.json", "package-lock.json of the eslint closure")
	nodeVer := flag.String("node", "26.15.0", "node.js version, verified against nodejs.org SHASUMS256.txt")
	flag.Parse()
	if *engine == "eslint" {
		if err := runESLint(*npmLock, *nodeVer); err != nil {
			fmt.Fprintln(os.Stderr, "lockgen:", err)
			os.Exit(1)
		}
		return
	}
	if *engine != "bandit" {
		fmt.Fprintln(os.Stderr, "lockgen: -engine must be bandit or eslint")
		os.Exit(2)
	}
	if err := run(*reqFile, *pbsTag, *pyVer); err != nil {
		fmt.Fprintln(os.Stderr, "lockgen:", err)
		os.Exit(1)
	}
}

func run(reqFile, pbsTag, pyVer string) error {
	reqs, err := parseRequirements(reqFile)
	if err != nil {
		return err
	}
	// Download every wheel once, whatever the number of platforms using it.
	type wheel struct {
		file fileJSON
		tag  string
		pkg  req
	}
	var wheels []wheel
	for _, r := range reqs {
		urls, err := pypiFiles(r)
		if err != nil {
			return err
		}
		for _, h := range r.hashes {
			u, ok := urls[h]
			if !ok {
				return fmt.Errorf("%s==%s: hash %s is not a file on PyPI", r.name, r.version, h)
			}
			size, err := fetchCheck(u.url, h)
			if err != nil {
				return err
			}
			if !strings.HasSuffix(u.filename, ".whl") {
				return fmt.Errorf("%s: only wheels are allowed", u.filename)
			}
			wheels = append(wheels, wheel{fileJSON{u.url, h, size, "wheel", u.filename}, wheelTag(u.filename), r})
		}
	}

	bandit := itemJSON{Name: "bandit", Version: versionOf(reqs, "bandit"), License: "Apache-2.0", Requires: []string{"python"}}
	python := itemJSON{Name: "python", Version: pyVer, License: "PSF-2.0"}
	sums, err := fetchText(fmt.Sprintf("https://github.com/astral-sh/python-build-standalone/releases/download/%s/SHA256SUMS", pbsTag))
	if err != nil {
		return err
	}
	for _, p := range platforms {
		var files []fileJSON
		for _, r := range reqs {
			if r.windowsOnly && p.os != "windows" {
				continue
			}
			var cand []fileJSON
			for _, w := range wheels {
				if w.pkg.name != r.name {
					continue
				}
				if w.tag == "none-any" || p.match(w.tag) {
					cand = append(cand, w.file)
				}
			}
			if len(cand) != 1 {
				return fmt.Errorf("%s on %s/%s: %d matching wheels, want exactly 1", r.name, p.os, p.arch, len(cand))
			}
			files = append(files, cand[0])
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Dest < files[j].Dest })
		bandit.Artifacts = append(bandit.Artifacts, artifactJSON{OS: p.os, Arch: p.arch, Kind: "file-set", Entry: "embedded:bandit-entry.py", Files: files})

		name := fmt.Sprintf("cpython-%s+%s-%s-install_only_stripped.tar.gz", pyVer, pbsTag, p.pbs)
		sum, err := sumFor(sums, name)
		if err != nil {
			return err
		}
		u := fmt.Sprintf("https://github.com/astral-sh/python-build-standalone/releases/download/%s/%s", pbsTag, url.PathEscape(name))
		size, err := fetchCheck(u, sum)
		if err != nil {
			return err
		}
		python.Artifacts = append(python.Artifacts, artifactJSON{OS: p.os, Arch: p.arch, URL: u, SHA256: sum, Size: size, Archive: "tar.gz", Executable: p.exe})
	}
	out := struct {
		Runtimes []itemJSON `json:"runtimes"`
		Engines  []itemJSON `json:"engines"`
	}{[]itemJSON{python}, []itemJSON{bandit}}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func versionOf(reqs []req, name string) string {
	for _, r := range reqs {
		if r.name == name {
			return r.version
		}
	}
	return ""
}

// wheelTag returns the "python-abi-platform" tail of a wheel file name reduced
// to what platform matching needs: "none-any" or the platform tag.
func wheelTag(filename string) string {
	parts := strings.Split(strings.TrimSuffix(filename, ".whl"), "-")
	if len(parts) < 5 {
		return filename
	}
	plat := parts[len(parts)-1]
	if plat == "any" && parts[len(parts)-2] == "none" {
		return "none-any"
	}
	return plat
}

func parseRequirements(path string) ([]req, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var reqs []req
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := reReq.FindStringSubmatch(line); m != nil {
			reqs = append(reqs, req{name: strings.ToLower(strings.ReplaceAll(m[1], "_", "-")), version: m[2], windowsOnly: m[3] != ""})
		} else if !strings.HasPrefix(line, "--hash=") {
			return nil, fmt.Errorf("%s: cannot parse %q", path, line)
		}
		for _, m := range reHash.FindAllStringSubmatch(line, -1) {
			if len(reqs) == 0 {
				return nil, fmt.Errorf("%s: hash before any requirement", path)
			}
			reqs[len(reqs)-1].hashes = append(reqs[len(reqs)-1].hashes, m[1])
		}
	}
	for _, r := range reqs {
		if len(r.hashes) == 0 {
			return nil, fmt.Errorf("%s==%s has no hash", r.name, r.version)
		}
	}
	return reqs, sc.Err()
}

type pypiFile struct{ url, filename string }

func pypiFiles(r req) (map[string]pypiFile, error) {
	body, err := fetchText(fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", r.name, r.version))
	if err != nil {
		return nil, err
	}
	var doc struct {
		URLs []struct {
			URL      string            `json:"url"`
			Filename string            `json:"filename"`
			Digests  map[string]string `json:"digests"`
		} `json:"urls"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", r.name, err)
	}
	m := map[string]pypiFile{}
	for _, f := range doc.URLs {
		u, err := url.Parse(f.URL)
		if err != nil || u.Scheme != "https" || u.Host != "files.pythonhosted.org" {
			return nil, fmt.Errorf("%s: unexpected download URL %q", r.name, f.URL)
		}
		m[f.Digests["sha256"]] = pypiFile{f.URL, f.Filename}
	}
	return m, nil
}

func fetchText(u string) (string, error) {
	resp, err := client.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return string(b), err
}

// fetchSHA512 downloads u, verifies its sha512 against want and returns its
// sha256 and size.
func fetchSHA512(u string, want []byte) (string, int64, error) {
	resp, err := client.Get(u)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", 0, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	h2, h5 := sha256.New(), sha512.New()
	n, err := io.Copy(io.MultiWriter(h2, h5), resp.Body)
	if err != nil {
		return "", 0, err
	}
	if !bytes.Equal(h5.Sum(nil), want) {
		return "", 0, fmt.Errorf("%s: sha512 does not match the lock's integrity", u)
	}
	return hex.EncodeToString(h2.Sum(nil)), n, nil
}

// fetchCheck downloads u, verifies its sha256 against want and returns its size.
func fetchCheck(u, want string) (int64, error) {
	resp, err := client.Get(u)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	if err != nil {
		return 0, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return 0, fmt.Errorf("%s: sha256 %s, want %s", u, got, want)
	}
	return n, nil
}

func sumFor(sums, name string) (string, error) {
	for _, l := range strings.Split(sums, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[1] == name {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("%s is not in SHA256SUMS", name)
}
