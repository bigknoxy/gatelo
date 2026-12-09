package engines

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

// EmbeddedPrefix starts the Entry of a file set whose entry script is part of
// the gatelo binary instead of the set: "embedded:<name>". The script is gatelo
// code reviewed in this repository, not a download, so the set (and its key)
// holds only the third-party files.
const EmbeddedPrefix = "embedded:"

const maxEmbeddedNameLen = 64

type embeddedEntry struct {
	file    string // base name; its extension is the one of the written script
	content []byte
	digest  string // hex SHA-256 of content
}

var (
	embeddedMu      sync.Mutex
	embeddedEntries = map[string]embeddedEntry{}
)

// RegisterEmbeddedEntry makes content the embedded entry script called name.
// file is its base name (only the extension is used on disk). Adapters call it
// from init with bytes they embed; a bad or repeated registration is a
// programming error and panics.
func RegisterEmbeddedEntry(name, file string, content []byte) {
	if err := registerEmbeddedEntry(name, file, content); err != nil {
		panic(err)
	}
}

func registerEmbeddedEntry(name, file string, content []byte) error {
	if err := checkEmbeddedName(name); err != nil {
		return err
	}
	if file == "" || file != filepath.Base(file) || strings.ContainsAny(file, `/\:`) {
		return fmt.Errorf("embedded entry %q: file name must be a plain name", name)
	}
	if len(content) == 0 {
		return fmt.Errorf("embedded entry %q: empty content", name)
	}
	sum := sha256.Sum256(content)
	embeddedMu.Lock()
	defer embeddedMu.Unlock()
	if _, dup := embeddedEntries[name]; dup {
		return fmt.Errorf("embedded entry %q is already registered", name)
	}
	embeddedEntries[name] = embeddedEntry{file: file, content: append([]byte(nil), content...), digest: hex.EncodeToString(sum[:])}
	return nil
}

func unregisterEmbeddedEntry(name string) {
	embeddedMu.Lock()
	defer embeddedMu.Unlock()
	delete(embeddedEntries, name)
}

func lookupEmbeddedEntry(name string) (embeddedEntry, bool) {
	embeddedMu.Lock()
	defer embeddedMu.Unlock()
	e, ok := embeddedEntries[name]
	return e, ok
}

func checkEmbeddedName(name string) error {
	if len(name) > maxEmbeddedNameLen || !reName.MatchString(name) {
		return fmt.Errorf("embedded entry name %s is not a valid name", clip(name))
	}
	return nil
}

// embeddedName reports whether entry is an embedded entry and its name.
func embeddedName(entry string) (string, bool) {
	return strings.CutPrefix(entry, EmbeddedPrefix)
}

// EmbeddedEntry returns the base name and a copy of the content of the entry
// registered under name. The runner writes it to a private temporary directory
// for each launch; nothing is stored in the cache.
func EmbeddedEntry(name string) (file string, content []byte, ok bool) {
	e, ok := lookupEmbeddedEntry(name)
	if !ok {
		return "", nil, false
	}
	return e.file, append([]byte(nil), e.content...), true
}
