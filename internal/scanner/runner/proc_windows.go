package runner

import "os/exec"

// isolate keeps the default cancellation: on Windows only the engine process
// itself is killed. Processes it spawned are not terminated (that needs a job
// object, which is not implemented).
func isolate(cmd *exec.Cmd) {
	cmd.Cancel = func() error { return killTree(cmd) }
}

func killTree(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
