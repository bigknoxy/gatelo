//go:build !windows

package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func gone(t *testing.T, pidFile string) {
	t.Helper()
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		if time.Now().After(end) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("process %d is still alive", pid)
		}
	}
}

func TestRunTimeoutKillsProcessGroup(t *testing.T) {
	root := t.TempDir()
	// The grandchild does not hold stderr, so only a group kill removes it.
	exe := script(t, "echo $$ > parent\nsleep 30 >/dev/null 2>&1 &\necho $! > child\nwait")
	r := Run(context.Background(), fake{}, exe, root, Options{Timeout: time.Second})
	if r.Status != StatusTimeout || r.Findings != nil || r.Duration > 10*time.Second {
		t.Fatalf("%+v", r)
	}
	gone(t, filepath.Join(root, "parent"))
	gone(t, filepath.Join(root, "child"))
}

func TestRunLingeringChildIsFailureAndKilled(t *testing.T) {
	root := t.TempDir()
	exe := script(t, emit(emptySARIF)+"\nsleep 30 &\necho $! > child")
	r := Run(context.Background(), fake{}, exe, root, Options{})
	if r.Status != StatusFailed || !strings.Contains(r.Reason, "left a process") {
		t.Fatalf("%+v", r)
	}
	gone(t, filepath.Join(root, "child"))
}

// The child holds none of the engine's pipes, so only an unconditional group
// kill after the exit removes it.
func TestRunKillsBackgroundChildAfterExit(t *testing.T) {
	for _, tc := range []struct {
		name, exit string
		want       Status
	}{
		{"success", "exit 0", StatusOK},
		{"failure", "exit 1", StatusFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			exe := script(t, "sleep 30 >/dev/null 2>&1 &\necho $! > child\n"+emit(emptySARIF)+"\n"+tc.exit)
			r := Run(context.Background(), fake{}, exe, root, Options{})
			if r.Status != tc.want {
				t.Fatalf("%+v", r)
			}
			gone(t, filepath.Join(root, "child"))
		})
	}
}
