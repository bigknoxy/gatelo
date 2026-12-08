// Package web embeds the built frontend assets.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

// DistFS returns the dist subtree of the embedded frontend build.
func DistFS() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}
