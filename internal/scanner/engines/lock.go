// Package engines is the scanner's engine manager: it parses engines.lock,
// downloads pinned engine artifacts, verifies them against their SHA-256 pins
// and extracts them safely into a content-addressed cache.
//
// This package never executes an engine. Ensure only returns the path of a
// verified executable.
package engines

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// SchemaVersion is the only engines.lock schema version this code accepts.
const SchemaVersion = 1

// maxArtifactSize is a hard ceiling on the declared size of a compressed
// archive (tar.gz / zip) lock entry. An artifact with archive "none" is
// extracted verbatim, so it is capped at DefaultMaxExtractBytes instead: the
// two limits must agree or the lock would accept an entry that can never be
// extracted, only discovered after a full download.
const maxArtifactSize int64 = 2 << 30 // 2 GiB

// Archive types.
const (
	ArchiveNone  = "none"
	ArchiveTarGz = "tar.gz"
	ArchiveZip   = "zip"
)

// Lock is the parsed engines.lock file.
type Lock struct {
	SchemaVersion int      `json:"schema_version"`
	Engines       []Engine `json:"engines"`
}

// Engine is one pinned engine.
type Engine struct {
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	License   string     `json:"license"` // SPDX identifier or expression
	Artifacts []Artifact `json:"artifacts"`
}

// Artifact is a per-platform download.
type Artifact struct {
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Archive    string `json:"archive"`    // none | tar.gz | zip
	Executable string `json:"executable"` // path inside the archive (file name when archive is none)
	// Signature is reserved. It is parsed and shape-checked but NOT verified.
	Signature *Signature `json:"signature,omitempty"`
}

// Signature is reserved metadata for future signature verification.
type Signature struct {
	Scheme   string `json:"scheme,omitempty"`
	URL      string `json:"url,omitempty"`
	Identity string `json:"identity,omitempty"`
}

// ParseOptions tunes lock validation.
type ParseOptions struct {
	// AllowInsecureLoopback permits http:// URLs whose host is 127.0.0.1,
	// localhost or ::1. Intended for tests only.
	AllowInsecureLoopback bool
}

var (
	reSHA256   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reName     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	rePlatform = regexp.MustCompile(`^[a-z0-9]+$`)
)

// ErrInvalidLock wraps all lock parse and validation failures.
var ErrInvalidLock = errors.New("invalid engines.lock")

func lockErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidLock, fmt.Sprintf(format, a...))
}

// LoadLock reads and parses the lock file at path.
func LoadLock(path string, opts ParseOptions) (*Lock, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseLock(data, opts)
}

// lockNode describes the exact set of keys allowed in a JSON object and the
// shape of its values. A nil keys map means "no object expected".
type lockNode struct {
	keys map[string]*lockNode
	elem *lockNode // element shape when the value is an array
}

var (
	leafNode      = &lockNode{}
	signatureNode = &lockNode{keys: map[string]*lockNode{"scheme": leafNode, "url": leafNode, "identity": leafNode}}
	artifactNode  = &lockNode{keys: map[string]*lockNode{
		"os": leafNode, "arch": leafNode, "url": leafNode, "sha256": leafNode, "size": leafNode,
		"archive": leafNode, "executable": leafNode, "signature": signatureNode,
	}}
	engineNode = &lockNode{keys: map[string]*lockNode{
		"name": leafNode, "version": leafNode, "license": leafNode,
		"artifacts": {elem: artifactNode},
	}}
	lockRoot = &lockNode{keys: map[string]*lockNode{
		"schema_version": leafNode, "engines": {elem: engineNode},
	}}
)

const maxLockDepth = 16

// scanKeys walks the document token by token and rejects duplicate keys in
// any object and any key that is not byte-exactly a schema name.
// encoding/json matches keys case-insensitively and lets the last duplicate
// win, which would let a reviewed-looking line be silently overridden.
func scanKeys(dec *json.Decoder, n *lockNode, path string, depth int) error {
	if depth > maxLockDepth {
		return lockErr("%s: nesting too deep", path)
	}
	tok, err := dec.Token()
	if err != nil {
		return lockErr("%v", err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return lockErr("%v", err)
			}
			k, _ := kt.(string)
			if seen[k] {
				return lockErr("%s: duplicate key %q", path, k)
			}
			seen[k] = true
			child := leafNode
			if n.keys != nil {
				c, known := n.keys[k]
				if !known {
					return lockErr("%s: unknown key %q (keys are case-sensitive)", path, k)
				}
				child = c
			}
			if err := scanKeys(dec, child, path+"."+k, depth+1); err != nil {
				return err
			}
		}
	case '[':
		child := leafNode
		if n.elem != nil {
			child = n.elem
		}
		for i := 0; dec.More(); i++ {
			if err := scanKeys(dec, child, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // closing delimiter
		return lockErr("%v", err)
	}
	return nil
}

// ParseLock strictly parses and validates lock content: duplicate and
// case-variant keys are rejected by a token-level pre-scan, then the document
// is decoded with unknown fields disallowed.
func ParseLock(data []byte, opts ParseOptions) (*Lock, error) {
	pre := json.NewDecoder(bytes.NewReader(data))
	if err := scanKeys(pre, lockRoot, "$", 0); err != nil {
		return nil, err
	}
	if _, err := pre.Token(); err != io.EOF {
		return nil, lockErr("trailing data after JSON document")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var l Lock
	if err := dec.Decode(&l); err != nil {
		return nil, lockErr("%v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, lockErr("trailing data after JSON document")
	}
	if err := l.validate(opts); err != nil {
		return nil, err
	}
	return &l, nil
}

func (l *Lock) validate(opts ParseOptions) error {
	if l.SchemaVersion != SchemaVersion {
		return lockErr("unsupported schema_version %d (want %d)", l.SchemaVersion, SchemaVersion)
	}
	seen := map[string]bool{}
	for i := range l.Engines {
		e := &l.Engines[i]
		if !reName.MatchString(e.Name) {
			return lockErr("engine[%d]: bad name %q", i, e.Name)
		}
		if seen[e.Name] {
			return lockErr("duplicate engine %q", e.Name)
		}
		seen[e.Name] = true
		if strings.TrimSpace(e.Version) == "" {
			return lockErr("engine %q: empty version", e.Name)
		}
		if strings.TrimSpace(e.License) == "" {
			return lockErr("engine %q: empty license", e.Name)
		}
		plats := map[string]bool{}
		for j := range e.Artifacts {
			a := &e.Artifacts[j]
			if err := a.validate(opts); err != nil {
				return lockErr("engine %q artifact[%d]: %v", e.Name, j, err)
			}
			k := a.OS + "/" + a.Arch
			if plats[k] {
				return lockErr("engine %q: duplicate platform %s", e.Name, k)
			}
			plats[k] = true
		}
	}
	return nil
}

func (a *Artifact) validate(opts ParseOptions) error {
	if !rePlatform.MatchString(a.OS) || !rePlatform.MatchString(a.Arch) {
		return fmt.Errorf("bad os/arch %q/%q", a.OS, a.Arch)
	}
	if err := validateURL(a.URL, opts); err != nil {
		return err
	}
	if !reSHA256.MatchString(a.SHA256) {
		return errors.New("sha256 must be 64 lowercase hex characters")
	}
	switch a.Archive {
	case ArchiveNone, ArchiveTarGz, ArchiveZip:
	default:
		return fmt.Errorf("unknown archive type %q", a.Archive)
	}
	limit := maxArtifactSize
	if a.Archive == ArchiveNone {
		limit = DefaultMaxExtractBytes
	}
	if a.Size <= 0 || a.Size > limit {
		return fmt.Errorf("size %d out of range for archive %q (1..%d)", a.Size, a.Archive, limit)
	}
	if a.Executable == "" {
		return errors.New("executable path required")
	}
	if a.Archive == ArchiveNone {
		if strings.ContainsAny(a.Executable, `/\`) || a.Executable == "." || a.Executable == ".." {
			return errors.New("executable must be a plain file name when archive is none")
		}
		if _, err := cleanArchivePath(a.Executable); err != nil {
			return fmt.Errorf("executable: %v", err)
		}
	} else if _, err := cleanArchivePath(a.Executable); err != nil {
		return fmt.Errorf("executable: %v", err)
	}
	return nil
}

func validateURL(raw string, opts ParseOptions) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("bad url: %v", err)
	}
	if u.Host == "" || u.User != nil {
		return errors.New("url must have a host and no userinfo")
	}
	return checkScheme(u, opts.AllowInsecureLoopback)
}

func checkScheme(u *url.URL, allowLoopback bool) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if allowLoopback && (h == "127.0.0.1" || h == "localhost" || h == "::1") {
			return nil
		}
	}
	return fmt.Errorf("url %q: only https is allowed", u.Redacted())
}

// Engine returns the named engine or nil.
func (l *Lock) Engine(name string) *Engine {
	for i := range l.Engines {
		if l.Engines[i].Name == name {
			return &l.Engines[i]
		}
	}
	return nil
}
