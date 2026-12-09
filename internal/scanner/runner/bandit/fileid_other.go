//go:build !unix

package bandit

import "io/fs"

// fileID is a file's device and inode; it is never recorded on this platform.
type fileID struct {
	Dev string `json:"dev"` // formatted: Stat_t.Dev width and sign vary by platform
	Ino uint64 `json:"ino"`
}

// identityOf reports no identity here, so only the regular-file check applies.
func identityOf(fs.FileInfo) (fileID, bool) { return fileID{}, false }
