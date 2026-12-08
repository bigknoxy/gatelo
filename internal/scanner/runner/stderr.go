package runner

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

// maxStderrLine caps one stderr line for StderrChecker. The prefix up to the
// cap is still checked; the rest of that line is discarded.
const maxStderrLine = 64 << 10

// Validator is implemented by adapters that reject a run the generic checks
// accept. It runs after the SARIF paths are checked and before suppression
// clearing and severity mapping. It may add warnings or fail the run; it
// cannot change the findings it is given. An error fails the run with
// StatusFailed.
type Validator interface {
	Validate(v Validation) (warnings []string, err error)
}

// Validation is the input to Validator. Findings is a deep copy: changes to it
// do not change the result.
type Validation struct {
	Root, Dir string
	Findings  []model.Finding
	// Stdout is the engine's standard output for a StdoutCapture adapter, and
	// nil otherwise.
	Stdout []byte
	// Notifications holds the warning, note and none notifications (see
	// sarif.Result.OtherNotifications). Error-level ones fail the run before
	// Validate is called.
	Notifications []sarif.Notification
}

// StderrChecker is implemented by adapters that must see engine stderr as it
// is written, not only its retained tail. Lines are split on LF only, so a CR
// before LF is kept, and empty lines are delivered. A line longer than
// maxStderrLine is delivered as its first maxStderrLine bytes (which may cut a
// UTF-8 sequence) and the rest is dropped. After the first error, no further
// lines are delivered and the run fails. The callback runs on the goroutine
// copying stderr and must return promptly. The run can only succeed if stderr
// was read to its end within waitDelay of the engine exiting.
type StderrChecker interface {
	CheckStderrLine(line string) error
}

// validation builds the input of one hook. Every reference is copied, so that
// no hook can change what the runner or a later hook sees.
func validation(root, dir string, findings []model.Finding, notes []sarif.Notification, stdout []byte) Validation {
	return Validation{Root: root, Dir: dir, Findings: cloneFindings(findings), Notifications: cloneNotifications(notes), Stdout: bytes.Clone(stdout)}
}

// lineChecker splits a stream into lines and passes each one to a
// StderrChecker. It keeps the first error and then ignores further lines. It
// never returns an error from Write, so the engine's stderr is never blocked.
type lineChecker struct {
	check func(string) error
	buf   []byte
	over  bool // the current line passed maxStderrLine; its rest is discarded
	err   error
}

func newLineChecker(c StderrChecker) *lineChecker {
	return &lineChecker{check: c.CheckStderrLine}
}

// Write implements io.Writer. It is never called on a nil lineChecker.
func (l *lineChecker) Write(p []byte) (int, error) {
	n := len(p)
	for {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			l.add(p)
			return n, nil
		}
		l.add(p[:i])
		l.endLine()
		p = p[i+1:]
	}
}

// add appends part of the current line up to the cap. Reaching the cap checks
// the prefix at once and discards the rest of the line.
func (l *lineChecker) add(part []byte) {
	if l.over || l.err != nil {
		return
	}
	room := maxStderrLine - len(l.buf)
	if len(part) > room {
		l.buf = append(l.buf, part[:room]...)
		l.over = true
		l.emit()
		return
	}
	l.buf = append(l.buf, part...)
}

func (l *lineChecker) endLine() {
	if !l.over {
		l.emit()
	}
	l.buf = l.buf[:0]
	l.over = false
}

func (l *lineChecker) emit() {
	if l.err == nil {
		l.err = l.check(string(l.buf))
	}
}

// finish checks a last line that has no newline and reports the first error.
// It is nil-safe, so a run without a StderrChecker passes nil. Call it only
// after the engine's stderr writes have finished.
func (l *lineChecker) finish() error {
	if l == nil {
		return nil
	}
	if !l.over && len(l.buf) > 0 {
		l.emit()
	}
	l.buf = nil
	return l.err
}

// execute runs cmd with its stderr going to stderr and, if stdout is not nil,
// its stdout going to stdout, then kills whatever is left of the engine's
// process group, before its output is read.
//
// With ownStderr false os/exec copies stderr. A stream the runner owns has its
// own pipe, because os/exec reports a copy cut by WaitDelay only when there is
// no other error, which hides it behind a non-zero exit. errCut and outCut then
// report that the copy of that stream did not reach EOF. Stdout is always owned
// when it is kept.
func execute(cmd *exec.Cmd, stderr io.Writer, ownStderr bool, stdout io.Writer) (errCut, outCut bool, waitErr error) {
	// The usual error of killTree is "no such process".
	kill := func() { _ = killTree(cmd) }
	if !ownStderr {
		cmd.Stderr = stderr
	}
	if !ownStderr && stdout == nil {
		waitErr = cmd.Run()
		kill()
		return false, false, waitErr
	}
	var streams ownedStreams
	defer streams.close()
	var errStream, outStream *ownedStream
	var err error
	if ownStderr {
		if errStream, err = streams.add(stderr); err != nil {
			return false, false, err
		}
		cmd.Stderr = errStream.w
	}
	if stdout != nil {
		if outStream, err = streams.add(stdout); err != nil {
			return false, false, err
		}
		cmd.Stdout = outStream.w
	}
	err = cmd.Start()
	streams.closeWriters() // only the engine's side may hold the write ends
	if err != nil {
		return false, false, err
	}
	done := streams.copyAll()
	waitErr = cmd.Wait()
	// Wait for EOF on every stream before killing: killing a process that holds
	// a pipe would produce an EOF that hides what it had yet to write.
	drain(done, &streams, waitDelay, kill)
	return errStream.cut(), outStream.cut(), waitErr
}

// ownedStream is one engine output stream copied by the runner.
type ownedStream struct {
	r, w *os.File
	dst  io.Writer
	err  error // from the copy; set before the channel of copyAll receives
}

// cut reports that the stream was not copied to EOF. A nil stream was not owned.
func (s *ownedStream) cut() bool { return s != nil && s.err != nil }

type ownedStreams []*ownedStream

func (o *ownedStreams) add(dst io.Writer) (*ownedStream, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	s := &ownedStream{r: r, w: w, dst: dst}
	*o = append(*o, s)
	return s, nil
}

func (o ownedStreams) closeWriters() {
	for _, s := range o {
		_ = s.w.Close()
	}
}

// copyAll copies every stream. The channel receives once all copies have ended,
// and nil only if all of them reached EOF.
func (o ownedStreams) copyAll() <-chan error {
	pending := make([]<-chan error, len(o))
	for i, s := range o {
		pending[i] = copyStream(s.dst, s.r)
	}
	done := make(chan error, 1)
	go func() {
		var all []error
		for i, s := range o {
			s.err = <-pending[i]
			all = append(all, s.err)
		}
		done <- errors.Join(all...)
	}()
	return done
}

// Close closes the read ends, which ends copies still waiting for EOF.
func (o *ownedStreams) Close() error {
	var all []error
	for _, s := range *o {
		all = append(all, s.r.Close())
	}
	return errors.Join(all...)
}

// close releases both ends of every pipe; closing one twice is harmless.
func (o *ownedStreams) close() {
	o.closeWriters()
	_ = o.Close()
}

// copyStream copies r to w on a new goroutine. The channel receives nil only if
// the copy reached EOF.
func copyStream(w io.Writer, r io.Reader) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(w, r)
		done <- err
	}()
	return done
}

// drain waits up to limit for the copy to finish and reports whether it was cut.
// The copy goroutine has ended when drain returns.
func drain(done <-chan error, r io.Closer, limit time.Duration, kill func()) (cut bool) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case err := <-done:
		kill()
		return err != nil
	case <-timer.C:
		_ = r.Close()
		kill() // where Close cannot interrupt a read, this ends it
		<-done
		return true
	}
}
