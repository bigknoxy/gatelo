package scancmd

import (
	"os"
	"syscall"
)

// cancelSignals stop a running engine.
var cancelSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}
