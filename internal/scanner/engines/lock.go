// Package engines is the scanner's engine manager: it parses engines.lock,
// downloads pinned engine artifacts, verifies them against their SHA-256 pins
// and extracts them safely into a content-addressed cache.
//
// This package never executes an engine. Ensure and Provision only return the
// paths of verified installs.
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
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Accepted engines.lock schema versions. Schema 2 adds runtimes, requires and
// file-set artifacts; a schema 1 file may not use any of them.
const (
	SchemaVersion  = 1
	SchemaVersion2 = 2
)

// maxArtifactSize is a hard ceiling on the declared size of a compressed
// archive (tar.gz / zip) lock entry. An artifact with archive "none" is
// extracted verbatim, so it is capped at DefaultMaxExtractBytes instead: the
// two limits must agree or the lock would accept an entry that can never be
// extracted, only discovered after a full download.
const maxArtifactSize int64 = 2 << 30 // 2 GiB

// File-set limits. A set is installed into one directory, so its limits follow
// the archive ones: each file is capped like a verbatim artifact, the downloads
// of a set together like one compressed archive, and the files copied verbatim
// (unpack "none") together by the extraction cap.
const (
	maxSetFileSize  = DefaultMaxExtractBytes // 1 GiB per file
	maxSetSize      = maxArtifactSize        // 2 GiB per set
	maxSetPlainSize = DefaultMaxExtractBytes // 1 GiB of unpack "none" files per set
	maxSetFiles     = DefaultMaxEntries
	maxDestLen      = 512
)

// Artifact kinds. An absent kind means KindArchive.
const (
	KindArchive = "archive"
	KindFileSet = "file-set"
)

// Unpack methods of a file in a file set.
const (
	UnpackNone  = "none"
	UnpackWheel = "wheel"
	UnpackNPM   = "npm"
)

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
	// Runtimes are interpreters or toolchains that engines require. They are
	// never selectable as engines. Schema 2 only.
	Runtimes []Engine `json:"runtimes,omitempty"`
}

// Engine is one pinned engine or runtime.
type Engine struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	License string `json:"license"` // SPDX identifier or expression
	// Requires names entries of Lock.Runtimes. Schema 2 only; a runtime has none.
	Requires  []string   `json:"requires,omitempty"`
	Artifacts []Artifact `json:"artifacts"`
}

// Artifact is a per-platform download. A KindArchive artifact uses URL,
// SHA256, Size, Archive and Executable; a KindFileSet artifact uses Files and
// Entry instead.
type Artifact struct {
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Kind       string `json:"kind,omitempty"` // archive (also when empty) | file-set; schema 2 only
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Archive    string `json:"archive"`    // none | tar.gz | zip
	Executable string `json:"executable"` // path inside the archive (file name when archive is none)
	// Files are the downloads of a file set.
	Files []SetFile `json:"files,omitempty"`
	// Entry is the Dest of the file the required runtime runs (file set only).
	// That file must have unpack "none".
	Entry string `json:"entry,omitempty"`
	// Signature is reserved. It is parsed and shape-checked but NOT verified.
	Signature *Signature `json:"signature,omitempty"`
}

// SetFile is one checksummed download of a file set.
type SetFile struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Unpack string `json:"unpack"` // none | wheel | npm
	Dest   string `json:"dest"`   // clean relative slash path; no duplicate or parent of another in the set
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
	keys     map[string]*lockNode
	elem     *lockNode // element shape when the value is an array
	nonEmpty bool      // the value must be a non-empty string
}

var (
	leafNode      = &lockNode{}
	signatureNode = &lockNode{keys: map[string]*lockNode{"scheme": leafNode, "url": leafNode, "identity": leafNode}}
	lockRootV1    = newLockRoot(SchemaVersion)
	lockRootV2    = newLockRoot(SchemaVersion2)
)

// newLockRoot builds the key tree of one schema version.
func newLockRoot(schema int) *lockNode {
	artifact := map[string]*lockNode{
		"os": leafNode, "arch": leafNode, "url": leafNode, "sha256": leafNode, "size": leafNode,
		"archive": leafNode, "executable": leafNode, "signature": signatureNode,
	}
	engine := map[string]*lockNode{
		"name": leafNode, "version": leafNode, "license": leafNode,
		"artifacts": {elem: &lockNode{keys: artifact}},
	}
	root := map[string]*lockNode{
		"schema_version": leafNode, "engines": {elem: &lockNode{keys: engine}},
	}
	if schema == SchemaVersion2 {
		setFile := &lockNode{keys: map[string]*lockNode{
			"url": leafNode, "sha256": leafNode, "size": leafNode, "unpack": leafNode, "dest": leafNode,
		}}
		// An explicit "" or null must not silently mean "archive".
		artifact["kind"] = &lockNode{nonEmpty: true}
		artifact["files"] = &lockNode{elem: setFile}
		artifact["entry"] = leafNode
		engine["requires"] = leafNode
		root["runtimes"] = &lockNode{elem: &lockNode{keys: engine}}
	}
	return &lockNode{keys: root}
}

const maxLockDepth = 16

// scanKeys walks the document token by token and rejects duplicate keys in
// any object and any key that is not byte-exactly a schema name.
// encoding/json matches keys case-insensitively and lets the last duplicate
// win, which would let a reviewed-looking line be silently overridden.
func scanKeys(dec *json.Decoder, n *lockNode, path string, depth int) error {
	if depth > maxLockDepth {
		return lockErr("%s: nesting too deep", clip(path))
	}
	tok, err := dec.Token()
	if err != nil {
		return lockErr("%s", cleanErr(err))
	}
	if n.nonEmpty {
		if v, ok := tok.(string); !ok || v == "" {
			return lockErr("%s: must be a non-empty string", clip(path))
		}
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
				return lockErr("%s", cleanErr(err))
			}
			k, _ := kt.(string)
			if seen[k] {
				return lockErr("%s: duplicate key %s", clip(path), clip(k))
			}
			seen[k] = true
			child := leafNode
			if n.keys != nil {
				c, known := n.keys[k]
				if !known {
					return lockErr("%s: unknown key %s (keys are case-sensitive)", clip(path), clip(k))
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
		return lockErr("%s", cleanErr(err))
	}
	return nil
}

// ParseLock strictly parses and validates lock content: duplicate and
// case-variant keys are rejected by a token-level pre-scan, then the document
// is decoded with unknown fields disallowed.
func ParseLock(data []byte, opts ParseOptions) (*Lock, error) {
	// The pre-scan allows the keys of every schema; a schema 1 document is
	// scanned again below, once its version is known.
	pre := json.NewDecoder(bytes.NewReader(data))
	if err := scanKeys(pre, lockRootV2, "$", 0); err != nil {
		return nil, err
	}
	if _, err := pre.Token(); err != io.EOF {
		return nil, lockErr("trailing data after JSON document")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var l Lock
	if err := dec.Decode(&l); err != nil {
		return nil, lockErr("%s", cleanErr(err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, lockErr("trailing data after JSON document")
	}
	if l.SchemaVersion == SchemaVersion {
		if err := scanKeys(json.NewDecoder(bytes.NewReader(data)), lockRootV1, "$", 0); err != nil {
			return nil, err
		}
	}
	if err := l.validate(opts); err != nil {
		return nil, err
	}
	if err := l.checkPresence(data); err != nil {
		return nil, err
	}
	return &l, nil
}

// Keys that belong to one artifact kind only.
var (
	archiveOnlyKeys = []string{"url", "sha256", "size", "archive", "executable"}
	fileSetOnlyKeys = []string{"files", "entry"}
)

// rawObject keeps which keys a JSON object has, whatever their values.
type rawObject map[string]json.RawMessage

// checkPresence applies the rules about keys that must be absent. The decoded
// Lock cannot tell an absent key from null, "" or 0, so data is decoded again.
// l must be the validated decoding of data, whose keys scanKeys has checked.
func (l *Lock) checkPresence(data []byte) error {
	var doc struct {
		Engines  []rawObject `json:"engines"`
		Runtimes []rawObject `json:"runtimes"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return lockErr("%s", cleanErr(err))
	}
	for i, r := range doc.Runtimes {
		if _, ok := r["requires"]; ok {
			return lockErr("runtime %s: a runtime cannot have requires", clip(l.Runtimes[i].Name))
		}
		if err := checkArtifactKeys("runtime", &l.Runtimes[i], r); err != nil {
			return err
		}
	}
	for i, e := range doc.Engines {
		// An empty or null list is not "no requires": the key means one runtime.
		if _, ok := e["requires"]; ok && len(l.Engines[i].Requires) == 0 {
			return lockErr("engine %s: requires must name exactly one runtime", clip(l.Engines[i].Name))
		}
		if err := checkArtifactKeys("engine", &l.Engines[i], e); err != nil {
			return err
		}
	}
	return nil
}

// checkArtifactKeys rejects an artifact that has a key of the other kind.
func checkArtifactKeys(what string, e *Engine, raw rawObject) error {
	var artifacts []rawObject
	if v, ok := raw["artifacts"]; ok {
		if err := json.Unmarshal(v, &artifacts); err != nil {
			return lockErr("%s", cleanErr(err))
		}
	}
	for j, a := range artifacts {
		kind, banned := e.Artifacts[j].kind(), fileSetOnlyKeys
		if kind == KindFileSet {
			banned = archiveOnlyKeys
		}
		for _, k := range banned {
			if _, ok := a[k]; ok {
				return lockErr("%s %s artifact[%d]: key %q is not allowed for kind %q", what, clip(e.Name), j, k, kind)
			}
		}
	}
	return nil
}

func (l *Lock) validate(opts ParseOptions) error {
	if l.SchemaVersion != SchemaVersion && l.SchemaVersion != SchemaVersion2 {
		return lockErr("unsupported schema_version %d (want %d or %d)", l.SchemaVersion, SchemaVersion, SchemaVersion2)
	}
	// A schema 2 lock exists to describe engines; an empty one is a mistake.
	// Schema 1 keeps accepting an empty list.
	if l.SchemaVersion == SchemaVersion2 && len(l.Engines) == 0 {
		return lockErr("schema_version %d requires at least one engine", SchemaVersion2)
	}
	// Runtimes and engines share one namespace, so a name never means both.
	seen := map[string]string{}
	runtimes := map[string]bool{}
	for i := range l.Runtimes {
		r := &l.Runtimes[i]
		if err := r.validate("runtime", i, seen, opts); err != nil {
			return err
		}
		for j := range r.Artifacts {
			if r.Artifacts[j].kind() != KindArchive {
				return lockErr("runtime %s artifact[%d]: a runtime artifact must be of kind %q", clip(r.Name), j, KindArchive)
			}
		}
		runtimes[r.Name] = true
	}
	for i := range l.Engines {
		e := &l.Engines[i]
		if err := e.validate("engine", i, seen, opts); err != nil {
			return err
		}
		required := map[string]bool{}
		for _, name := range e.Requires {
			if !runtimes[name] {
				return lockErr("engine %s: requires unknown runtime %s", clip(e.Name), clip(name))
			}
			if required[name] {
				return lockErr("engine %s: requires %s twice", clip(e.Name), clip(name))
			}
			required[name] = true
		}
		// The required runtime is the engine's interpreter, so there is one.
		if len(e.Requires) > 1 {
			return lockErr("engine %s: requires must name exactly one runtime", clip(e.Name))
		}
		for _, name := range e.Requires {
			r := l.Runtime(name)
			for _, a := range e.Artifacts {
				if r.platformArtifact(a.OS+"/"+a.Arch) == nil {
					return lockErr("engine %s: required runtime %s has no artifact for platform %s",
						clip(e.Name), clip(name), clip(a.OS+"/"+a.Arch))
				}
			}
		}
	}
	return nil
}

// validate checks the fields engines and runtimes share. seen maps every name
// accepted so far to what it names.
func (e *Engine) validate(what string, i int, seen map[string]string, opts ParseOptions) error {
	if !reName.MatchString(e.Name) {
		return lockErr("%s[%d]: bad name %s", what, i, clip(e.Name))
	}
	if prev, ok := seen[e.Name]; ok {
		if prev != what {
			return lockErr("%s %s: name is already used by a %s", what, clip(e.Name), prev)
		}
		return lockErr("duplicate %s %s", what, clip(e.Name))
	}
	seen[e.Name] = what
	if strings.TrimSpace(e.Version) == "" {
		return lockErr("%s %s: empty version", what, clip(e.Name))
	}
	if strings.TrimSpace(e.License) == "" {
		return lockErr("%s %s: empty license", what, clip(e.Name))
	}
	plats := map[string]bool{}
	for j := range e.Artifacts {
		a := &e.Artifacts[j]
		if err := a.validate(opts); err != nil {
			return lockErr("%s %s artifact[%d]: %v", what, clip(e.Name), j, err)
		}
		k := a.OS + "/" + a.Arch
		if plats[k] {
			return lockErr("%s %s: duplicate platform %s", what, clip(e.Name), clip(k))
		}
		plats[k] = true
	}
	return nil
}

// kind returns the artifact kind with the default applied.
func (a *Artifact) kind() string {
	if a.Kind == "" {
		return KindArchive
	}
	return a.Kind
}

func (a *Artifact) validate(opts ParseOptions) error {
	if !rePlatform.MatchString(a.OS) || !rePlatform.MatchString(a.Arch) {
		return fmt.Errorf("bad os/arch %s/%s", clip(a.OS), clip(a.Arch))
	}
	switch a.kind() {
	case KindArchive:
		return a.validateArchive(opts)
	case KindFileSet:
		return a.validateFileSet(opts)
	}
	return fmt.Errorf("unknown artifact kind %s", clip(a.Kind))
}

func (a *Artifact) validateArchive(opts ParseOptions) error {
	if err := validateURL(a.URL, opts); err != nil {
		return err
	}
	if !reSHA256.MatchString(a.SHA256) {
		return errors.New("sha256 must be 64 lowercase hex characters")
	}
	switch a.Archive {
	case ArchiveNone, ArchiveTarGz, ArchiveZip:
	default:
		return fmt.Errorf("unknown archive type %s", clip(a.Archive))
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
	}
	if _, err := cleanArchivePath(a.Executable); err != nil {
		return fmt.Errorf("executable: %s", cleanErr(err))
	}
	return nil
}

func (a *Artifact) validateFileSet(opts ParseOptions) error {
	if len(a.Files) < 2 || len(a.Files) > maxSetFiles {
		return fmt.Errorf("a file set needs 2..%d files, got %d", maxSetFiles, len(a.Files))
	}
	var total, plain int64
	// Keyed by lower case: names differing only in case are one file on the
	// default macOS and Windows filesystems.
	folded := map[string]*SetFile{}
	dests := map[string]bool{}
	for i := range a.Files {
		f := &a.Files[i]
		if err := f.validate(opts); err != nil {
			return fmt.Errorf("files[%d]: %v", i, err)
		}
		k := strings.ToLower(f.Dest)
		if folded[k] != nil {
			return fmt.Errorf("files[%d]: duplicate dest %s", i, clip(f.Dest))
		}
		folded[k] = f
		dests[f.Dest] = true
		// Each size is at most maxSetFileSize and the totals are checked after
		// every addition, so neither sum can overflow.
		total += f.Size
		if total > maxSetSize {
			return fmt.Errorf("file set size exceeds %d", maxSetSize)
		}
		if f.Unpack == UnpackNone {
			plain += f.Size
			if plain > maxSetPlainSize {
				return fmt.Errorf("file set size of unpack %q files exceeds %d", UnpackNone, maxSetPlainSize)
			}
		}
	}
	// No dest may be a directory of another: both cannot be files in one tree.
	// The one exception is npm nesting: a package that needs its own copy of a
	// dependency lives in <parent>/node_modules/<name>, and both are npm
	// unpacks into disjoint directories.
	for i := range a.Files {
		f := &a.Files[i]
		k := strings.ToLower(f.Dest)
		for j := 0; j < len(k); j++ {
			if k[j] != '/' {
				continue
			}
			parent := folded[k[:j]]
			if parent == nil {
				continue
			}
			if !nestsInNodeModules(parent, f) {
				return fmt.Errorf("files[%d]: dest %s is inside the dest of another file", i, clip(f.Dest))
			}
		}
	}
	if a.Entry == "" {
		return errors.New("entry required")
	}
	if name, ok := embeddedName(a.Entry); ok {
		// The script is gatelo's own, not a file of the set.
		return checkEmbeddedName(name)
	}
	if !dests[a.Entry] {
		return fmt.Errorf("entry %s is not the dest of any file", clip(a.Entry))
	}
	for _, f := range a.Files {
		if f.Dest == a.Entry && f.Unpack != UnpackNone {
			return fmt.Errorf("entry %s must be a file with unpack %q", clip(a.Entry), UnpackNone)
		}
	}
	return nil
}

// nestsInNodeModules reports whether child is an npm package nested under the
// npm package parent, as <parent>/node_modules/<name>. The parent's dest must
// match exactly, not only after case folding.
func nestsInNodeModules(parent, child *SetFile) bool {
	if parent.Unpack != UnpackNPM || child.Unpack != UnpackNPM {
		return false
	}
	rest, ok := strings.CutPrefix(child.Dest, parent.Dest+"/node_modules/")
	return ok && rest != ""
}

func (f *SetFile) validate(opts ParseOptions) error {
	if err := validateURL(f.URL, opts); err != nil {
		return err
	}
	if !reSHA256.MatchString(f.SHA256) {
		return errors.New("sha256 must be 64 lowercase hex characters")
	}
	if f.Size <= 0 || f.Size > maxSetFileSize {
		return fmt.Errorf("size %d out of range (1..%d)", f.Size, maxSetFileSize)
	}
	switch f.Unpack {
	case UnpackNone, UnpackWheel, UnpackNPM:
	default:
		return fmt.Errorf("unknown unpack method %s", clip(f.Unpack))
	}
	return validateDest(f.Dest)
}

// validateDest accepts only a path that is already in the clean form the
// extractor would use: relative, slash-separated, with no "." or ".." element,
// no empty element and no control character.
func validateDest(d string) error {
	if len(d) > maxDestLen {
		return fmt.Errorf("dest longer than %d bytes", maxDestLen)
	}
	if strings.IndexFunc(d, unsafeRune) >= 0 {
		return fmt.Errorf("dest %s contains a control character", clip(d))
	}
	c, err := cleanArchivePath(d)
	if err != nil {
		return fmt.Errorf("dest: %s", cleanErr(err))
	}
	if c != d {
		return fmt.Errorf("dest %s is not a clean relative path", clip(d))
	}
	if strings.EqualFold(d, manifestName) {
		return fmt.Errorf("dest %s is a reserved name", clip(d))
	}
	return nil
}

// maxEcho bounds how much lock content an error message repeats.
const maxEcho = 200

// unsafeRune reports runes that can drive or reorder terminal output.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// truncate cuts s to maxEcho bytes on a rune boundary, marking the cut.
func truncate(s string) string {
	if len(s) <= maxEcho {
		return s
	}
	cut := maxEcho
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// clip quotes lock content for an error message, bounded and escaped.
func clip(s string) string { return strconv.QuoteToGraphic(truncate(s)) }

// cleanErr bounds the text of an error that may repeat lock content.
func cleanErr(err error) string {
	return truncate(strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return '?'
		}
		return r
	}, err.Error()))
}

func validateURL(raw string, opts ParseOptions) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("bad url: %s", cleanErr(err))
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
	return fmt.Errorf("url %s: only https is allowed", clip(u.Redacted()))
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

// platformArtifact returns the artifact for an "os/arch" platform or nil.
func (e *Engine) platformArtifact(platform string) *Artifact {
	for i := range e.Artifacts {
		if a := &e.Artifacts[i]; a.OS+"/"+a.Arch == platform {
			return a
		}
	}
	return nil
}

// Runtime returns the named runtime or nil.
func (l *Lock) Runtime(name string) *Engine {
	for i := range l.Runtimes {
		if l.Runtimes[i].Name == name {
			return &l.Runtimes[i]
		}
	}
	return nil
}
