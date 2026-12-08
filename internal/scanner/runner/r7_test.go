//go:build !windows

package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type r7Fake struct {
	fake
	mode     StdoutMode
	prepare  func(root, dir string) error
	validate func(Validation) ([]string, error)
}

func (a r7Fake) Stdout() StdoutMode { return a.mode }

func (a r7Fake) Prepare(root, dir string) ([]string, error) {
	if a.prepare == nil {
		return nil, nil
	}
	return nil, a.prepare(root, dir)
}

func (a r7Fake) Validate(v Validation) ([]string, error) {
	if a.validate == nil {
		return nil, nil
	}
	return a.validate(v)
}

// r7Checked also owns stderr.
type r7Checked struct{ r7Fake }

func (r7Checked) CheckStderrLine(string) error { return nil }

func r7Run(t *testing.T, a Adapter, body string, opts Options) Result {
	t.Helper()
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	return Run(context.Background(), a, script(t, body), root, opts)
}

func r7Cap(t *testing.T, n int) {
	t.Helper()
	old := maxSARIFBytes
	maxSARIFBytes = int64(n)
	t.Cleanup(func() { maxSARIFBytes = old })
}

func r7Print(s string) string { return "printf '%s' '" + s + "'" }

func r7Failed(t *testing.T, r Result, reason string) {
	t.Helper()
	if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, reason) {
		t.Fatalf("want failure %q, got %+v", reason, r)
	}
}

type r7FailWriter struct {
	short bool
	err   error
}

func (w r7FailWriter) Write(p []byte) (int, error) {
	if w.short {
		return len(p) - 1, nil
	}
	return 0, w.err
}

// r7Write calls Write once and fails the test if it does not return.
func r7Write(t *testing.T, c *cappedWriter, p string) {
	t.Helper()
	type reply struct {
		n   int
		err error
	}
	done := make(chan reply, 1)
	go func() {
		n, err := c.Write([]byte(p))
		done <- reply{n, err}
	}()
	select {
	case r := <-done:
		if r.n != len(p) || r.err != nil {
			t.Fatalf("Write(%q) = %d, %v; want %d, nil", p, r.n, r.err, len(p))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Write(%q) did not return", p)
	}
}

func TestR7CappedWriter(t *testing.T) {
	for _, writes := range [][]string{{"abcd"}, {"ab", "cd", ""}} {
		var buf bytes.Buffer
		calls := 0
		c := &cappedWriter{w: &buf, remaining: 4, onFail: func() { calls++ }}
		for _, p := range writes {
			r7Write(t, c, p)
		}
		if c.over || calls != 0 || buf.String() != "abcd" {
			t.Fatalf("at cap: over=%v calls=%d %q", c.over, calls, buf.String())
		}
		r7Write(t, c, "e")
		r7Write(t, c, "fg")
		if !c.over || calls != 1 || buf.String() != "abcd" {
			t.Fatalf("past cap: over=%v calls=%d %q", c.over, calls, buf.String())
		}
	}
	var buf bytes.Buffer
	c := &cappedWriter{w: &buf, remaining: 4, onFail: func() {}}
	r7Write(t, c, "abcde")
	if !c.over || buf.String() != "abcd" {
		t.Fatalf("one write past cap: over=%v %q", c.over, buf.String())
	}
}

func TestR7CappedWriterHidesWriteErrors(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		w    r7FailWriter
		want error
	}{{r7FailWriter{err: boom}, boom}, {r7FailWriter{short: true}, io.ErrShortWrite}} {
		calls := 0
		c := &cappedWriter{w: tc.w, remaining: 100, onFail: func() { calls++ }}
		r7Write(t, c, "abc")
		r7Write(t, c, "def")
		if !errors.Is(c.err, tc.want) || calls != 1 || c.over {
			t.Fatalf("err=%v calls=%d over=%v", c.err, calls, c.over)
		}
	}
}

func TestR7StdoutIsSARIF(t *testing.T) {
	// The engine ignores out; stderr is not merged into the result.
	r := r7Run(t, r7Fake{mode: StdoutIsSARIF}, "echo noise >&2\n"+r7Print(oneSARIF), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 || !strings.Contains(r.StderrTail, "noise") {
		t.Fatalf("%+v", r)
	}
	// The same with the runner owning stderr too, and a successful non-zero exit.
	r = r7Run(t, r7Checked{r7Fake{mode: StdoutIsSARIF}}, "echo noise >&2\n"+r7Print(oneSARIF)+"\nexit 3", Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 || !strings.Contains(r.StderrTail, "noise") {
		t.Fatalf("%+v", r)
	}
}

func TestR7StdoutDiscardIsDefault(t *testing.T) {
	r := r7Run(t, r7Fake{}, "echo junk\n"+emit(emptySARIF), Options{})
	if r.Status != StatusOK {
		t.Fatalf("%+v", r)
	}
	r7Failed(t, r7Run(t, r7Fake{}, r7Print(emptySARIF), Options{}), "wrote no SARIF file")
}

func TestR7ExactlyAtCap(t *testing.T) {
	r7Cap(t, len(oneSARIF))
	r := r7Run(t, r7Fake{mode: StdoutIsSARIF}, r7Print(oneSARIF), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
}

// The first cap bytes are valid SARIF, so only the overflow check can fail the
// run.
func TestR7CapPlusOne(t *testing.T) {
	r7Cap(t, len(oneSARIF))
	for _, mode := range []StdoutMode{StdoutIsSARIF, StdoutCapture} {
		body := emit(oneSARIF) + "\n" + r7Print(oneSARIF+" ")
		if mode == StdoutIsSARIF {
			body = r7Print(oneSARIF + " ")
		}
		r := r7Run(t, r7Fake{mode: mode}, body, Options{})
		r7Failed(t, r, fmt.Sprintf("engine output exceeds %d bytes", len(oneSARIF)))
	}
}

func TestR7EndlessWriterTerminates(t *testing.T) {
	r7Cap(t, 1<<16)
	for name, body := range map[string]string{
		"engine": "exec yes",
		// The engine exits at once and leaves the writer behind.
		"child": "yes &\nexit 0",
	} {
		for _, a := range []Adapter{r7Fake{mode: StdoutIsSARIF}, r7Checked{r7Fake{mode: StdoutCapture}}} {
			start := time.Now()
			r := r7Run(t, a, body, Options{Timeout: time.Minute})
			r7Failed(t, r, "engine output exceeds 65536 bytes")
			if d := time.Since(start); d > 30*time.Second {
				t.Fatalf("%s took %s", name, d)
			}
		}
	}
}

func TestR7TimeoutWhileCapturing(t *testing.T) {
	r := r7Run(t, r7Fake{mode: StdoutIsSARIF}, r7Print(oneSARIF)+"\nexec sleep 30", Options{Timeout: 300 * time.Millisecond})
	if r.Status != StatusTimeout || r.Findings != nil {
		t.Fatalf("%+v", r)
	}
}

func TestR7NonZeroExitWithValidSARIFFails(t *testing.T) {
	r7Failed(t, r7Run(t, r7Fake{mode: StdoutIsSARIF}, r7Print(oneSARIF)+"\nexit 1", Options{}), "exit code 1")
}

func TestR7EmptyStdoutFails(t *testing.T) {
	r7Failed(t, r7Run(t, r7Fake{mode: StdoutIsSARIF}, "exit 0", Options{}), "empty SARIF file")
}

// A child that keeps stdout open fails the run, also behind a successful
// non-zero exit, where os/exec alone would not report ErrWaitDelay.
func TestR7ChildHoldingStdoutFails(t *testing.T) {
	for _, code := range []int{0, 3} {
		body := fmt.Sprintf("%s\nsleep 30 2>/dev/null &\nexit %d", r7Print(oneSARIF), code)
		for _, a := range []Adapter{r7Fake{mode: StdoutIsSARIF}, r7Checked{r7Fake{mode: StdoutIsSARIF}}} {
			r7Failed(t, r7Run(t, a, body, Options{}), "left a process holding its output open")
		}
	}
}

// Output written by a child after the engine exits, within waitDelay, is kept.
func TestR7LateChildOutputIsRead(t *testing.T) {
	half := len(oneSARIF) / 2
	body := r7Print(oneSARIF[:half]) + "\n(sleep 1; " + r7Print(oneSARIF[half:]) + ") 2>/dev/null &\nexit 0"
	r := r7Run(t, r7Checked{r7Fake{mode: StdoutIsSARIF}}, body, Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestR7PreparedFileFailsBeforeStart(t *testing.T) {
	for mode, name := range map[StdoutMode]string{StdoutIsSARIF: "result.sarif", StdoutCapture: "stdout"} {
		marker := filepath.Join(t.TempDir(), "ran")
		a := r7Fake{mode: mode, prepare: func(_, dir string) error {
			return os.WriteFile(filepath.Join(dir, name), []byte(oneSARIF), 0o600)
		}}
		r := r7Run(t, a, "touch '"+marker+"'\n"+emit(oneSARIF), Options{})
		r7Failed(t, r, "engine stdout file")
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("engine was started: %v", err)
		}
	}
}

func TestR7UnknownModeFails(t *testing.T) {
	r7Failed(t, r7Run(t, r7Fake{mode: 99}, emit(oneSARIF), Options{}), "unknown stdout mode 99")
}

func TestR7CaptureReachesValidate(t *testing.T) {
	for _, want := range []string{"line one\nline two\x00", ""} {
		var got []byte
		a := r7Fake{mode: StdoutCapture, validate: func(v Validation) ([]string, error) {
			got = v.Stdout
			info, err := os.Stat(filepath.Join(v.Dir, "stdout"))
			if err != nil || info.Mode().Perm() != 0o600 {
				return nil, fmt.Errorf("capture file: %v %v", info, err)
			}
			return nil, nil
		}}
		body := emit(oneSARIF) + "\necho err >&2\n"
		if want != "" {
			body += `printf 'line one\nline two\000'`
		}
		r := r7Run(t, a, body, Options{})
		if r.Status != StatusOK || len(r.Findings) != 1 || got == nil || string(got) != want {
			t.Fatalf("%+v stdout=%q", r, got)
		}
	}
}

func TestR7ReplacedCaptureFails(t *testing.T) {
	body := emit(oneSARIF) + "\nd=$(dirname \"$1\")\nrm \"$d/stdout\"\nln -s \"$1\" \"$d/stdout\""
	r7Failed(t, r7Run(t, r7Fake{mode: StdoutCapture}, body, Options{}), "not a regular file")
}

type r7BadFile struct {
	io.WriteCloser
	write, close error
}

func (f r7BadFile) Write(p []byte) (int, error) {
	if f.write != nil {
		return 0, f.write
	}
	return f.WriteCloser.Write(p)
}

func (f r7BadFile) Close() error { return errors.Join(f.WriteCloser.Close(), f.close) }

func TestR7StorageErrorsFail(t *testing.T) {
	t.Cleanup(func() { wrapStdoutFile = nil })
	for _, tc := range []struct {
		bad  r7BadFile
		body string
		want string
	}{
		{r7BadFile{write: errors.New("disk full")}, r7Print(oneSARIF) + "\nexec sleep 30", "engine stdout: disk full"},
		{r7BadFile{close: errors.New("close lost")}, r7Print(oneSARIF), "engine stdout: close lost"},
	} {
		wrapStdoutFile = func(w io.WriteCloser) io.WriteCloser {
			bad := tc.bad
			bad.WriteCloser = w
			return bad
		}
		r7Failed(t, r7Run(t, r7Fake{mode: StdoutIsSARIF}, tc.body, Options{Timeout: time.Minute}), tc.want)
	}
}
