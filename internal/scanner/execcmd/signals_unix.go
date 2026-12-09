//go:build !windows

package execcmd

import (
	"os"
	"syscall"
)

// cancelSignals stop the build gatelo exec started.
var cancelSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
