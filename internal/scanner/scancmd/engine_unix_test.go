//go:build !windows

package scancmd

import (
	"bytes"
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"gatelo/internal/scanner/engines"
)

// Without a handler the signal kills this test binary, which fails the test.
func TestEngineCancelledBySIGHUP(t *testing.T) {
	root, _ := testRepo(t)
	fakeEngine(t, "kill -HUP $PPID\nexec sleep 30")
	start := time.Now()
	code, out, errs := scan("--local", "--root", root, "--engine", "gitleaks")
	if code != 2 || !strings.Contains(errs, "cancelled") || time.Since(start) > 20*time.Second {
		t.Fatal(code, out, errs)
	}
}

// signalOnEngineStatus sends a signal after the engine has returned success.
type signalOnEngineStatus struct {
	bytes.Buffer
	t   *testing.T
	ctx context.Context
}

func (w *signalOnEngineStatus) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("status=ok")) {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			w.t.Fatal(err)
		}
		select {
		case <-w.ctx.Done():
		case <-time.After(5 * time.Second):
			w.t.Fatal("engine context was not cancelled")
		}
	}
	return w.Buffer.Write(p)
}

func TestEngineCancelledAfterSuccess(t *testing.T) {
	root, _ := testRepo(t)
	fakeEngine(t, emit(leakSARIF))
	engine := provision
	stderr := &signalOnEngineStatus{t: t}
	stubProvision(t, func(ctx context.Context, name string) (engines.Provisioned, error) {
		stderr.ctx = ctx
		return engine(ctx, name)
	})
	var stdout bytes.Buffer
	code := Run([]string{"--local", "--root", root, "--engine", "gitleaks"}, &stdout, stderr)
	if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "gate was not evaluated") {
		t.Fatal(code, stdout.String(), stderr.String())
	}
}
