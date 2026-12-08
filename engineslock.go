// Package gatelo embeds the repository's engines.lock so the scanner binary
// carries the pins it was built with.
package gatelo

import _ "embed"

// EnginesLock is the content of the repository-root engines.lock.
//
//go:embed engines.lock
var EnginesLock []byte
