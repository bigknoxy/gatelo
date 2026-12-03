//go:build !windows

package scancmd

import (
	"os"
	"syscall"
)

// cancelSignals stop a running engine. SIGHUP is what a closed terminal or a
// cancelled CI step may send.
var cancelSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
