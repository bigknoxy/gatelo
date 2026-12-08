// Package version holds build metadata, overridden at link time via -ldflags.
package version

// Set with: -ldflags "-X gatelo/internal/version.Version=... -X ...Commit=... -X ...Date=..."
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// Info is the build metadata as served by the API.
type Info struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"buildDate"`
}

// Get returns the current build metadata.
func Get() Info { return Info{Version: Version, Commit: Commit, Date: Date} }
