//go:build unix

package bandit

import (
	"fmt"
	"io/fs"
	"syscall"
)

// fileID is a file's device and inode.
type fileID struct {
	Dev string `json:"dev"` // formatted: Stat_t.Dev width and sign vary by platform
	Ino uint64 `json:"ino"`
}

// identityOf returns the file's device and inode, and false when the platform
// does not provide them.
func identityOf(info fs.FileInfo) (fileID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{Dev: fmt.Sprint(st.Dev), Ino: st.Ino}, true
}
