package runner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The test binary runs itself as a parent that is then killed outright.
func TestEngineDiesWithKilledParent(t *testing.T) {
	if exe := os.Getenv("PDEATH_ENGINE"); exe != "" {
		Run(context.Background(), fake{}, exe, os.Getenv("PDEATH_ROOT"), Options{})
		return
	}
	root := t.TempDir()
	exe := script(t, "echo $$ > pid.tmp\nmv pid.tmp pid\nexec sleep 30 >/dev/null 2>&1")
	parent := exec.Command(os.Args[0], "-test.run=^TestEngineDiesWithKilledParent$")
	parent.Env = append(os.Environ(), "PDEATH_ENGINE="+exe, "PDEATH_ROOT="+root)
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(root, "pid")
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		if time.Now().After(end) {
			_ = parent.Process.Kill()
			t.Fatal("engine did not start")
		}
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = parent.Wait()
	gone(t, pidFile)
}
