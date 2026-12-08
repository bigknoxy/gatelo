//go:build !windows && !linux

package runner

import "syscall"

// setParentDeathSignal does nothing: macOS has no equivalent of the Linux
// parent-death signal, so an engine outlives a parent that is killed outright.
func setParentDeathSignal(*syscall.SysProcAttr) {}
