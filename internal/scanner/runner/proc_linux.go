package runner

import "syscall"

// setParentDeathSignal has the kernel kill the engine if this process dies
// without cleaning up (SIGKILL, out of memory). It covers the engine only, not
// processes the engine started.
func setParentDeathSignal(attr *syscall.SysProcAttr) { attr.Pdeathsig = syscall.SIGKILL }
