package runner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// StdoutMode says what the runner does with an engine's standard output.
type StdoutMode int

// Stdout modes.
const (
	// StdoutDiscard sends stdout to the null device. It is the default.
	StdoutDiscard StdoutMode = iota
	// StdoutIsSARIF writes stdout to the out path given to Argv, which Argv may
	// ignore. The file must not exist before the engine starts.
	StdoutIsSARIF
	// StdoutCapture writes stdout to the file "stdout" in the run's private
	// directory and passes its content to Validator as Validation.Stdout. The
	// file must not exist before the engine starts.
	StdoutCapture
)

// StdoutReporter is implemented by adapters that need engine stdout. With a
// mode other than StdoutDiscard, the run fails if stdout exceeds the SARIF size
// limit, cannot be stored, or is not read to its end within waitDelay of the
// engine exiting. Stderr is never merged into it.
type StdoutReporter interface {
	Stdout() StdoutMode
}

// cappedWriter stores at most remaining bytes in w. Past that, or when w fails,
// it records the fact, calls onFail once and discards everything further. Write
// always reports success, so that the engine is never left blocked on a pipe
// nobody reads. Read over and err only after the last Write has returned.
type cappedWriter struct {
	w         io.Writer
	remaining int64
	onFail    func()
	over      bool  // more than the allowed bytes were written
	err       error // the first error from w
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && !c.over && c.err == nil {
		if c.remaining <= 0 {
			c.over = true
			c.onFail()
			break
		}
		chunk := p[:min(int64(len(p)), c.remaining)]
		written, err := c.w.Write(chunk)
		if err == nil && written != len(chunk) {
			err = io.ErrShortWrite
		}
		if err != nil {
			c.err = err
			c.onFail()
			break
		}
		c.remaining -= int64(len(chunk))
		p = p[len(chunk):]
	}
	return n, nil
}

// wrapStdoutFile, if set, wraps the file that receives stdout. Tests use it to
// make writing or closing fail.
var wrapStdoutFile func(io.WriteCloser) io.WriteCloser

// stdoutSink is the destination of a captured stdout. A nil *stdoutSink stands
// for StdoutDiscard.
type stdoutSink struct {
	file   io.WriteCloser
	writer *cappedWriter
}

// newStdoutSink creates the file for mode. It returns nil for StdoutDiscard.
// onFail is called if the output overflows or cannot be written.
func newStdoutSink(mode StdoutMode, dir, out string, onFail func()) (*stdoutSink, error) {
	var path string
	switch mode {
	case StdoutDiscard:
		return nil, nil
	case StdoutIsSARIF:
		path = out
	case StdoutCapture:
		path = filepath.Join(dir, stdoutName)
	default:
		return nil, fmt.Errorf("adapter returned unknown stdout mode %d", int(mode))
	}
	// O_EXCL: the runner alone creates the file; anything already there, a
	// symlink included, fails the run.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("engine stdout file: %w", err)
	}
	var file io.WriteCloser = f
	if wrapStdoutFile != nil {
		file = wrapStdoutFile(file)
	}
	return &stdoutSink{file: file, writer: &cappedWriter{w: file, remaining: maxSARIFBytes, onFail: onFail}}, nil
}

// finish closes the file and reports an overflow, a write error or a close
// error, in that order. Call it only after the last write has returned.
func (s *stdoutSink) finish() error {
	if s == nil {
		return nil
	}
	closeErr := s.file.Close()
	switch {
	case s.writer.over:
		return fmt.Errorf("engine output exceeds %d bytes", maxSARIFBytes)
	case s.writer.err != nil:
		return fmt.Errorf("engine stdout: %w", s.writer.err)
	case closeErr != nil:
		return fmt.Errorf("engine stdout: %w", closeErr)
	}
	return nil
}

// stdoutName is the file StdoutCapture writes in the run's private directory.
const stdoutName = "stdout"

// readCapture reads the file written for StdoutCapture. It may be empty, but it
// must still be a regular file no larger than maxSARIFBytes.
func readCapture(dir string) ([]byte, error) {
	path := filepath.Join(dir, stdoutName)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("engine stdout file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("engine stdout file is not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("engine stdout file: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("engine stdout file: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("engine stdout file changed while being opened")
	}
	data, err := readLimited(f, maxSARIFBytes)
	if errors.Is(err, errSARIFTooLarge) {
		return nil, fmt.Errorf("engine output exceeds %d bytes", maxSARIFBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("engine stdout file: %w", err)
	}
	return data, nil
}
