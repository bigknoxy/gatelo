// Package runner executes a provisioned analysis engine as a subprocess and
// turns its SARIF output into findings. It fails closed: anything other than a
// successful exit with complete, parseable SARIF is not "zero findings".
//
// An engine may also be not applicable to a tree: the optional Applicability
// hook is checked before provisioning, and a not-applicable engine neither
// downloads nor runs. Such an engine is reported separately and is never counted
// as a clean run; an error from the hook fails the run.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
)

// Adapter describes how to run one engine.
type Adapter interface {
	// Name is the engine's name in engines.lock.
	Name() string
	// Argv returns the full command line (argv[0] is exe). The process runs
	// with its working directory set to root and must write SARIF to out, unless
	// the adapter's StdoutReporter returns StdoutIsSARIF.
	Argv(exe, root, out string) []string
	// Succeeded reports whether the exit code means "ran successfully".
	Succeeded(exitCode int) bool
}

// SeverityMapper is implemented by adapters whose engine does not report a
// usable severity in SARIF.
type SeverityMapper interface {
	Severity(model.Finding) model.Severity
}

// EngineSeverityMapper is implemented by adapters whose severity is reported
// in engine-specific SARIF rule or result properties.
type EngineSeverityMapper interface {
	EngineSeverity(f model.Finding, o sarif.Origin) (model.Severity, error)
}

// RawPathReporter is implemented by adapters whose engine writes plain file
// paths, not URI references, as SARIF artifact URIs.
type RawPathReporter interface {
	RawPaths() bool
}

// StdinProvider is implemented by adapters whose engine reads its input from
// standard input. StdinFile names a plain file in the run's private directory,
// written by Prepare; the runner opens it read-only and gives it to the engine
// as standard input. Without the hook the engine reads the null device.
type StdinProvider interface {
	StdinFile() string
}

// Preparer is implemented by adapters that must check the analysed tree or
// write files before the engine starts. dir is the run's private temporary
// directory, the one that holds the out path later given to Argv. An error
// fails the run without starting the engine. Warnings are copied to the result.
type Preparer interface {
	Prepare(root, dir string) (warnings []string, err error)
}

// Applicability is an optional hook an adapter implements to report that the
// engine has nothing to analyse on the tree. It is checked before provisioning,
// so a not-applicable engine downloads and runs nothing. An adapter without the
// hook, such as Gitleaks, always runs.
//
// Applies must not follow symlinks and must count every file the engine could
// analyse, plus look-alikes (for example "A.PY" or a shebang script), so a
// tree cannot dodge the engine by renaming files. A missing root file such as
// go.mod is not a reason to skip: for Go engines any .go file anywhere makes
// the engine applicable, and a missing go.mod is then a Prepare failure.
type Applicability interface {
	Applies(root string) (ok bool, reason string, err error)
}

// Status is the outcome of one engine run.
type Status string

// Statuses.
const (
	StatusOK            Status = "ok"
	StatusFailed        Status = "failed"
	StatusTimeout       Status = "timeout"
	StatusNotApplicable Status = "not-applicable"
)

const (
	// DefaultTimeout bounds one engine run.
	DefaultTimeout = 10 * time.Minute

	defaultStderrBytes = 8 << 10
	// waitDelay bounds how long Wait lingers when the engine has exited (or
	// been killed) but something else still holds its stderr pipe.
	waitDelay = 5 * time.Second
)

// Options tunes Run.
type Options struct {
	Version     string        // engine version from engines.lock, copied to the result
	Timeout     time.Duration // 0 means DefaultTimeout
	StderrBytes int           // size of the retained stderr tail; 0 means 8 KiB

	// Interpreter and Entry launch a script engine; set both or neither. With
	// them the exe given to Run must be empty, Entry takes its place in the
	// adapter's Argv (which must return it as argv[0]) and the process is
	// [Interpreter, interpreter flags..., Entry, argv[1:]...]. Both must be
	// clean absolute paths. See interpreterFlags for the flags.
	Interpreter string
	Entry       string
	// InstallDir is the engine's install directory. It is required with Entry,
	// which must lie inside it.
	InstallDir string
	// EntryContent and EntryFile launch a script that is part of the gatelo
	// binary instead of a file of the install: Entry must then be empty. For
	// each launch Run writes EntryContent, read-only, as EntryFile (a plain base
	// name whose extension the interpreter sees) into a new private temporary
	// directory, runs it from there, and removes it afterwards. InstallDir is
	// still required; for Node it is where the script's modules are resolved.
	EntryContent []byte
	EntryFile    string
	// Runtimes maps each provisioned runtime to its absolute install
	// directory. It is passed to an EnvProvider. With Entry it must hold exactly
	// the runtime of Interpreter, whose name selects the flags. An engine
	// launched by its own executable may have one too (a toolchain).
	Runtimes map[string]string
}

// Result is the outcome of Run. Findings, Coverage and Partial are only set
// when Status is StatusOK.
type Result struct {
	Engine     string
	Version    string
	Status     Status
	Duration   time.Duration
	Findings   []model.Finding
	Reason     string // why Status is not ok
	StderrTail string // control characters other than newline and tab are replaced
	Warnings   []string
	Coverage   Coverage // zero, so not Known, unless the adapter is a CoverageReporter
	Partial    bool     // some files were skipped: len(Coverage.Skipped) > 0
}

// CheckApplies runs the Applicability hook of a. When a has no hook it returns a
// zero Result and true, so the caller provisions and runs the engine as before.
// When the hook reports the engine does not apply it returns a
// StatusNotApplicable result and false; the caller must not provision or run it.
// When the hook returns an error it returns a StatusFailed result whose Reason
// starts with "applicability: " and false; the caller must fail the scan. The
// reason is sanitised the same way other reasons are.
func CheckApplies(a Adapter, root string) (Result, bool) {
	res := Result{Engine: a.Name()}
	ha, ok := a.(Applicability)
	if !ok {
		return res, true
	}
	apply, reason, err := ha.Applies(root)
	if err != nil {
		res.Status = StatusFailed
		res.Reason = "applicability: " + reasonText(err.Error())
		return res, false
	}
	if !apply {
		res.Status = StatusNotApplicable
		res.Reason = reasonText(reason)
		return res, false
	}
	return res, true
}

// Run executes the engine at exe against the directory root. For a script
// engine exe is empty and opts names the Interpreter and Entry.
func Run(ctx context.Context, a Adapter, exe, root string, opts Options) Result {
	res := Result{Engine: a.Name(), Version: opts.Version, Status: StatusFailed}
	start := time.Now()
	limit := opts.StderrBytes
	if limit <= 0 {
		limit = defaultStderrBytes
	}
	tail := &tailBuffer{max: limit}
	var lines *lineChecker
	var stderr io.Writer = tail
	if c, ok := a.(StderrChecker); ok {
		lines = newLineChecker(c)
		stderr = io.MultiWriter(tail, lines)
	}
	var coverage Coverage
	status, findings, err := run(ctx, a, exe, root, opts, stderr, lines, &res.Warnings, &coverage)
	res.Duration = time.Since(start)
	res.StderrTail = tail.String()
	res.Status = status
	if err != nil {
		res.Reason = err.Error()
		return res
	}
	res.Findings = findings
	res.Coverage = coverage
	res.Partial = len(coverage.Skipped) > 0
	return res
}

func run(ctx context.Context, a Adapter, exe, root string, opts Options, stderr io.Writer, lines *lineChecker, warnings *[]string, coverage *Coverage) (Status, []model.Finding, error) {
	fail := func(format string, args ...any) (Status, []model.Finding, error) {
		return StatusFailed, nil, fmt.Errorf(format, args...)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if err := checkLaunch(exe, opts); err != nil {
		return fail("launch: %w", err)
	}
	interpreted := opts.Entry != "" || len(opts.EntryContent) > 0
	// The process runs in root, so relative paths would change meaning.
	var err error
	if !interpreted {
		if exe, err = filepath.Abs(exe); err != nil {
			return fail("executable: %w", err)
		}
	}
	// Engines such as Ruff report absolute paths with symlinks resolved, which
	// are made relative to this root, so it must be resolved too.
	root, err = filepath.Abs(root)
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		return fail("root: %w", err)
	}
	// engineDir is where the engine is installed; target is what the adapter is
	// given as its executable.
	target, engineDir := exe, filepath.Dir(exe)
	var prefix []string // put before the adapter's command line
	if interpreted {
		// Everything the interpreter opens that gatelo wrote (the embedded
		// entry, the Node bootstrap) goes into this one private directory.
		launchDir, cleanup, err := launchDirectory(root)
		defer cleanup()
		if err != nil {
			return fail("launch: %w", err)
		}
		flags, err := interpreterLaunch(root, opts, launchDir)
		if err != nil {
			return fail("launch: %w", err)
		}
		target, engineDir = opts.Entry, opts.InstallDir
		if len(opts.EntryContent) > 0 {
			if target, err = writeEntry(launchDir, opts); err != nil {
				return fail("launch: %w", err)
			}
		}
		prefix = append([]string{opts.Interpreter}, flags...)
	}
	dir, err := os.MkdirTemp("", "gatelo-engine-*") // created 0700
	if err != nil {
		return fail("output directory: %w", err)
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.Abs(dir)
	if err != nil {
		return fail("output directory: %w", err)
	}
	inside, err := within(root, dir)
	if err != nil {
		return fail("output directory: %w", err)
	}
	if inside {
		return fail("the temporary directory is inside the analysed root; set TMPDIR (TMP on Windows) outside it")
	}
	out := filepath.Join(dir, "result.sarif")
	if p, ok := a.(Preparer); ok {
		w, err := p.Prepare(root, dir)
		*warnings = w
		if err != nil {
			return fail("%w", err)
		}
	}
	env := allowedEnv(os.Environ(), runtime.GOOS)
	input := EnvInput{Dir: dir, Runtimes: copyRuntimes(opts.Runtimes)}
	if p, ok := a.(EnvProvider); ok {
		env, err = providedEnv(p, env, engineDir, input)
		if err != nil {
			return fail("environment: %s", reasonText(err.Error()))
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if preflight, ok := a.(Preflight); ok {
		if err := preflight.Preflight(runCtx, root, input); err != nil {
			return fail("preflight: %s", reasonText(err.Error()))
		}
	}

	if len(opts.EntryContent) > 0 {
		// The embedded entry lives in a per-run directory, so it learns where
		// its engine is installed from the environment.
		env, err = mergeEnv(env, []string{"GATELO_ENGINE_DIR=" + opts.InstallDir}, runtime.GOOS)
		if err != nil {
			return fail("environment: %s", reasonText(err.Error()))
		}
	}

	argv := a.Argv(target, root, out)
	if len(argv) == 0 {
		return fail("adapter returned an empty command line")
	}
	if interpreted {
		// Anything else in front would be run by the interpreter instead of
		// the verified entry, or be read as one of its options.
		if argv[0] != target {
			return fail("adapter command line does not start with the engine entry")
		}
		argv = append(prefix, argv...)
	}
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Dir = root
	cmd.Env = env
	cmd.Stdin = nil // the null device: the engine reads EOF
	if p, ok := a.(StdinProvider); ok {
		f, err := openStdinFile(dir, p.StdinFile())
		if err != nil {
			return fail("stdin: %s", reasonText(err.Error()))
		}
		defer f.Close()
		cmd.Stdin = f
	}
	cmd.Stdout = nil
	mode := StdoutDiscard
	if s, ok := a.(StdoutReporter); ok {
		mode = s.Stdout()
	}
	cmd.WaitDelay = waitDelay
	isolate(cmd)

	// On Linux the parent-death signal set by isolate is tied to the thread
	// that starts the process, so that thread must outlive the engine.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sink, err := newStdoutSink(mode, dir, out, cancel)
	if err != nil {
		return fail("%w", err)
	}
	var stdout io.Writer // stays a nil interface when stdout is discarded
	if sink != nil {
		stdout = sink.writer
	}
	cut, stdoutCut, waitErr := execute(cmd, stderr, lines != nil, stdout)
	// Overflow and storage failures come first: they cancel the run themselves.
	if err := sink.finish(); err != nil {
		return fail("%w", err)
	}
	// A stderr check failure wins over everything that follows, exit 0 included.
	if err := lines.finish(); err != nil {
		return fail("engine stderr: %s", reasonText(err.Error()))
	}
	// Unchecked stderr is never a successful run, whatever the exit code.
	if cut {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return StatusTimeout, nil, fmt.Errorf("exceeded the %s time limit", timeout)
		}
		if runCtx.Err() != nil {
			return fail("cancelled: %w", runCtx.Err())
		}
		var exit *exec.ExitError
		if waitErr == nil || errors.As(waitErr, &exit) {
			return fail("engine stderr was not read to the end")
		}
	}
	// Partly read stdout is never a successful run either.
	if stdoutCut {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return StatusTimeout, nil, fmt.Errorf("exceeded the %s time limit", timeout)
		}
		if runCtx.Err() != nil {
			return fail("cancelled: %w", runCtx.Err())
		}
		return fail("engine exited but left a process holding its output open")
	}
	code := 0
	if waitErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return StatusTimeout, nil, fmt.Errorf("exceeded the %s time limit", timeout)
		}
		if runCtx.Err() != nil {
			return fail("cancelled: %w", runCtx.Err())
		}
		if errors.Is(waitErr, exec.ErrWaitDelay) {
			return fail("engine exited but left a process holding its output open")
		}
		var exit *exec.ExitError
		if !errors.As(waitErr, &exit) {
			return fail("run: %w", waitErr)
		}
		code = exit.ExitCode()
		if code < 0 {
			return fail("engine was terminated: %w", waitErr)
		}
	}
	if !a.Succeeded(code) {
		return fail("exit code %d", code)
	}
	raw := false
	if r, ok := a.(RawPathReporter); ok {
		raw = r.RawPaths()
	}
	var doc sarifDoc
	if c, ok := a.(OutputConverter); ok {
		doc, err = readConvertedDoc(out, root, a.Name(), raw, c)
	} else {
		doc, err = readSARIFDoc(out, root, a.Name(), raw)
	}
	if err != nil {
		return fail("%w", err)
	}
	*warnings = append(*warnings, doc.warnings...)
	var captured []byte
	if mode == StdoutCapture {
		if captured, err = readCapture(dir); err != nil {
			return fail("%w", err)
		}
	}
	return finish(a, doc, root, dir, captured, warnings, coverage)
}

// finish is the part of a run after the engine's output has been read and
// checked as SARIF: Validate, Coverage, suppression clearing and severity
// mapping. Run and Ingest share it.
func finish(a Adapter, doc sarifDoc, root, dir string, captured []byte, warnings *[]string, coverage *Coverage) (Status, []model.Finding, error) {
	fail := func(format string, args ...any) (Status, []model.Finding, error) {
		return StatusFailed, nil, fmt.Errorf(format, args...)
	}
	findings := doc.findings
	if v, ok := a.(Validator); ok {
		vw, err := v.Validate(validation(root, dir, findings, doc.notifications, captured))
		for _, w := range vw {
			*warnings = append(*warnings, sanitize(w))
		}
		if err != nil {
			return fail("validation: %s", reasonText(err.Error()))
		}
	}
	if c, ok := a.(CoverageReporter); ok {
		reported, err := c.Coverage(validation(root, dir, findings, doc.notifications, captured))
		if err != nil {
			return fail("coverage: %s", reasonText(err.Error()))
		}
		checked, err := checkCoverage(root, reported, findings)
		if err != nil {
			return fail("coverage: %s", reasonText(err.Error()))
		}
		*coverage = checked
		if len(checked.Skipped) > 0 {
			*warnings = append(*warnings, skippedWarning(a.Name(), checked.Skipped))
		}
	}
	// Suppressions are cleared here, after Validate (which must see them) and
	// before severity mapping.
	if n := ignoreSuppressions(findings); n > 0 {
		*warnings = append(*warnings, fmt.Sprintf("%s: %d suppressions in the analysed tree were ignored", a.Name(), n))
	}
	legacyMapper, hasLegacyMapper := a.(SeverityMapper)
	engineMapper, hasEngineMapper := a.(EngineSeverityMapper)
	if hasLegacyMapper && hasEngineMapper {
		return fail("adapter implements two severity hooks")
	}
	if hasEngineMapper {
		for i := range findings {
			severity, err := engineMapper.EngineSeverity(findings[i], doc.origins[i])
			if err != nil {
				return fail("engine severity: %w", err)
			}
			if !severity.Valid() {
				return fail("engine severity mapper returned invalid severity %q", severity)
			}
			findings[i].Severity = severity
		}
	} else if hasLegacyMapper {
		for i := range findings {
			findings[i].Severity = legacyMapper.Severity(findings[i])
		}
	}
	return StatusOK, findings, nil
}

// providedEnv returns base with the variables of p merged into it. A PATH from
// p may name only directories inside a runtime of in or inside engineDir: the
// directory of the provisioned executable, or the install directory of a script
// engine. The adapter's own command line does not widen it. The directories are
// fixed before p runs.
func providedEnv(p EnvProvider, base []string, engineDir string, in EnvInput) ([]string, error) {
	dirs := []string{engineDir}
	for _, d := range in.Runtimes {
		dirs = append(dirs, d)
	}
	extra, err := p.Env(in)
	if err != nil {
		return nil, err
	}
	return mergeEnv(base, extra, runtime.GOOS, dirs...)
}

// maxSuppressionNote bounds the bytes an ignored suppression adds to a message.
const maxSuppressionNote = 300

// ignoreSuppressions puts every suppressed finding of an engine run back into
// effect, noting the suppression in its message, and returns how many there
// were. Every engine config is pinned and has no suppression input of its own,
// so any suppression in engine output comes from content of the analysed tree.
func ignoreSuppressions(findings []model.Finding) int {
	n := 0
	for i := range findings {
		s := findings[i].Suppressed
		if s == nil {
			continue
		}
		findings[i].Message += suppressionNote(*s)
		findings[i].Suppressed = nil
		n++
	}
	return n
}

// suppressionNote describes s in at most maxSuppressionNote bytes. Its fields
// come from the engine's output, so they are cleaned first.
func suppressionNote(s model.Suppression) string {
	note := " [suppression ignored: " + reasonText(s.Kind)
	if reason := reasonText(s.Reason); reason != "" {
		note += ": " + reason
	}
	if limit := maxSuppressionNote - len("]"); len(note) > limit {
		for limit > 0 && !utf8.RuneStart(note[limit]) {
			limit--
		}
		note = note[:limit]
	}
	return note + "]"
}

// readSARIF reads the engine's output. A missing, empty, invalid or partly
// unreadable file is an error, never an empty result. The returned warnings
// describe findings that were kept but had a location dropped.
func readSARIF(path, root, engine string, rawPaths bool) ([]model.Finding, []string, error) {
	doc, err := readSARIFDoc(path, root, engine, rawPaths)
	if err != nil {
		return nil, nil, err
	}
	return doc.findings, doc.warnings, nil
}

// sarifDoc is the checked content of one engine's SARIF output.
type sarifDoc struct {
	findings      []model.Finding
	warnings      []string
	notifications []sarif.Notification // warning, note and none, for Validator
	origins       []sarif.Origin       // SARIF details aligned with findings
}

// readSARIFDoc is readSARIF, also returning the notifications for Validator.
func readSARIFDoc(path, root, engine string, rawPaths bool) (sarifDoc, error) {
	data, err := readSARIFFile(path)
	if err != nil {
		return sarifDoc{}, err
	}
	return parseSARIFDoc(data, root, engine, rawPaths)
}

// parseSARIFDoc checks SARIF bytes from an engine, or from its OutputConverter.
func parseSARIFDoc(data []byte, root, engine string, rawPaths bool) (sarifDoc, error) {
	// LocalPaths: the engine ran on this machine, so a backslash is a path
	// separator only on Windows. Every engine gets this, not only raw ones.
	parsed, err := sarif.Parse(bytes.NewReader(data), sarif.Options{Root: root, EngineID: engine, MaxBytes: maxSARIFBytes, RawPaths: rawPaths, LocalPaths: true, Invocations: true})
	if err != nil {
		return sarifDoc{}, fmt.Errorf("SARIF output: %w", err)
	}
	if err := validateOriginAlignment(parsed.Findings, parsed.Origins); err != nil {
		return sarifDoc{}, err
	}
	if parsed.RunCount == 0 {
		return sarifDoc{}, errors.New("SARIF output contains no runs")
	}
	if parsed.ExternalResults {
		return sarifDoc{}, errors.New("SARIF output refers to results in externalPropertyFileReferences, which are not supported")
	}
	if n := len(parsed.Skipped); n > 0 {
		return sarifDoc{}, fmt.Errorf("SARIF output: %d result(s) could not be imported (first: %s)", n, sanitize(parsed.Skipped[0].Reason))
	}
	var errorNotifications []sarif.Notification
	for _, n := range parsed.Notifications {
		if n.Level == "error" {
			errorNotifications = append(errorNotifications, n)
		}
	}
	warnings, err := validateFindingPaths(root, parsed.Findings, errorNotifications, parsed.DroppedSecondaryLocations)
	if err != nil {
		return sarifDoc{}, err
	}
	if err := notificationFailure(parsed); err != nil {
		return sarifDoc{}, err
	}
	// Checked after the failures above, so their more specific reasons win.
	if parsed.OtherNotificationsOverflow {
		return sarifDoc{}, errors.New("SARIF output has too many warning, note and none notifications to keep them all")
	}
	for i := range parsed.Findings {
		for k, v := range parsed.Findings[i].Fingerprints {
			if v == "" {
				delete(parsed.Findings[i].Fingerprints, k)
			}
		}
	}
	return sarifDoc{findings: parsed.Findings, warnings: warnings, notifications: parsed.OtherNotifications, origins: parsed.Origins}, nil
}

func validateOriginAlignment(findings []model.Finding, origins []sarif.Origin) error {
	if len(origins) != len(findings) {
		return fmt.Errorf("SARIF output: %d origin(s) for %d finding(s)", len(origins), len(findings))
	}
	return nil
}

// notificationFailure reports unsuccessful invocations and error notifications.
func notificationFailure(parsed *sarif.Result) error {
	var count int
	var message string
	var paths []string
	seen := make(map[string]bool)
	for _, n := range parsed.Notifications {
		if n.Level != "error" {
			continue
		}
		count++
		if count == 1 {
			message = reasonText(n.Message)
		}
		for _, p := range n.Paths {
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	if !parsed.ExecutionFailed && count == 0 {
		return nil
	}
	var parts []string
	if parsed.ExecutionFailed {
		parts = append(parts, "tool reported unsuccessful execution")
	}
	if count > 0 {
		detail := fmt.Sprintf("%d error notification(s)", count)
		if message != "" {
			detail += ", first: " + message
		}
		parts = append(parts, detail)
	}
	if len(paths) > 0 {
		shown := paths
		if len(shown) > 5 {
			shown = shown[:5]
		}
		clean := make([]string, len(shown))
		for i, p := range shown {
			clean[i] = reasonText(p)
		}
		detail := "paths: " + strings.Join(clean, ", ")
		if len(paths) > len(shown) {
			detail += fmt.Sprintf(" and %d more", len(paths)-len(shown))
		}
		parts = append(parts, detail)
	}
	return fmt.Errorf("SARIF output: %s", strings.Join(parts, "; "))
}

// reasonText bounds untrusted text and strips terminal control characters.
func reasonText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) {
			return -1
		}
		return r
	}, sanitize(s))
	r := []rune(s)
	if len(r) > 200 {
		r = r[:200]
	}
	return string(r)
}

// errSARIFTooLarge reports SARIF output beyond maxSARIFBytes.
var errSARIFTooLarge = errors.New("SARIF output exceeds the size limit")

// readSARIFFile returns the content of the engine's output file. The file is
// opened once; its type and size are checked on the open handle, and no more
// than one byte beyond the limit is ever read.
func readSARIFFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("engine reported success but wrote no SARIF file")
	}
	if err != nil {
		return nil, fmt.Errorf("SARIF output: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("SARIF output is not a regular file")
	}
	// Non-blocking, so that a FIFO swapped in after the Lstat cannot stall the
	// open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("SARIF output: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("SARIF output: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("SARIF output changed while being opened")
	}
	if opened.Size() == 0 {
		return nil, errors.New("engine reported success but wrote an empty SARIF file")
	}
	tooLarge := fmt.Errorf("SARIF output exceeds the %d byte limit", maxSARIFBytes)
	if opened.Size() > maxSARIFBytes {
		return nil, tooLarge
	}
	if afterSARIFStat != nil {
		afterSARIFStat()
	}
	data, err := readLimited(f, maxSARIFBytes)
	if errors.Is(err, errSARIFTooLarge) {
		return nil, tooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("SARIF output: %w", err)
	}
	return data, nil
}

// readLimited reads r to its end. More than limit bytes is errSARIFTooLarge.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errSARIFTooLarge
	}
	return data, nil
}

// validateFindingPaths checks the primary location of every finding and every
// notification path against the tree under dir. A bad primary or notification
// path is an error: the run fails. A bad secondary location is dropped from
// its finding; the finding itself is kept. The warning counts those together
// with the parserDropped locations that the parser had already left out.
// Running out of file descriptors or of the name budget is an error wherever
// it happens.
func validateFindingPaths(dir string, findings []model.Finding, notes []sarif.Notification, parserDropped int) ([]string, error) {
	c, err := newPathChecker(dir)
	if err != nil {
		return nil, err
	}
	defer c.close()
	for i := range findings {
		if err := c.check(findings[i].Location.Path); err != nil {
			return nil, err
		}
	}
	for _, n := range notes {
		for _, p := range n.Paths {
			if err := c.check(p); err != nil {
				return nil, err
			}
		}
	}
	var warnings []string
	dropped := parserDropped
	for i := range findings {
		kept := findings[i].SecondaryLocations[:0]
		for _, loc := range findings[i].SecondaryLocations {
			if err := c.check(loc.Path); err != nil {
				if exhausted(err) {
					return nil, err
				}
				dropped++
				continue
			}
			kept = append(kept, loc)
		}
		findings[i].SecondaryLocations = kept
	}
	if dropped > 0 {
		warnings = append(warnings, fmt.Sprintf("dropped %d secondary location(s) that were invalid, failed validation or exceeded the per-finding limit", dropped))
	}
	return warnings, nil
}

const (
	// maxPathComponents bounds the depth of one finding path.
	maxPathComponents = 256
	// dirChunk is the number of directory entries read at a time.
	dirChunk = 1024
)

// Variables only so that tests can lower them.
var (
	// maxDirEntries bounds the entries read from one directory for the
	// exact-name check.
	maxDirEntries = 100_000
	// maxOpenDirs bounds the directory handles, the root included, that one
	// path checker keeps open, not the size of the tree: a full cache evicts
	// the directories that are not on the path being checked. Only a path with
	// at least maxOpenDirs directories can exceed it, by less than its depth.
	maxOpenDirs = 4096
	// maxCachedNames and maxCachedNameBytes bound the entry names read, and
	// their total length, over all the directory reads of one path checker. A
	// directory read again after eviction counts again.
	maxCachedNames     = 1_000_000
	maxCachedNameBytes = 64 << 20
	// maxSARIFBytes bounds the output read from one engine run.
	maxSARIFBytes int64 = 64 << 20
	// afterSARIFStat, if set, runs between the size check of the SARIF file
	// and the read. Tests use it to change the file at that point.
	afterSARIFStat func()
)

var errTooManyNames = errors.New("the directories on finding paths hold too much to check exact names")

// exhausted reports whether err means the checker cannot go on, as opposed to
// one path being bad.
func exhausted(err error) bool {
	return errors.Is(err, errTooManyNames) ||
		errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

// cleanError is an error whose text, which may repeat a path, is sanitised.
type cleanError struct{ err error }

func (e cleanError) Error() string { return sanitize(e.err.Error()) }
func (e cleanError) Unwrap() error { return e.err }

// pathChecker validates finding paths against one tree. It walks by handle:
// each directory is verified when opened, then held open, and everything below
// it is reached through that handle, never by resolving a longer path string
// again. An evicted directory is verified again when it is next needed.
type pathChecker struct {
	dirs map[string]*checkedDir // by local path; "." is the root
	// beforeOpen, if set, runs between the Lstat and the open of a directory.
	// Tests use it to change the tree at that point.
	beforeOpen func(dir string)
	budget     nameBudget
}

// nameBudget counts the entry names read over all directory reads of one
// checker.
type nameBudget struct{ names, bytes int }

func (b *nameBudget) add(name string) error {
	b.names++
	b.bytes += len(name)
	if b.names > maxCachedNames {
		return fmt.Errorf("%w: more than %d directory entries", errTooManyNames, maxCachedNames)
	}
	if b.bytes > maxCachedNameBytes {
		return fmt.Errorf("%w: more than %d bytes of directory entry names", errTooManyNames, maxCachedNameBytes)
	}
	return nil
}

// checkedDir is an open, verified directory and its listing, read on first use.
type checkedDir struct {
	handle  *os.Root
	listed  bool
	names   map[string]bool // exact entry names
	listErr error
}

func newPathChecker(dir string) (*pathChecker, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open scan root: %w", err)
	}
	return &pathChecker{dirs: map[string]*checkedDir{".": {handle: root}}}, nil
}

func (c *pathChecker) close() {
	for _, d := range c.dirs {
		_ = d.handle.Close()
	}
}

// entries returns the exact entry names of d. The result, good or bad, is
// kept while d stays cached, so that an over-large directory is not read again
// for every path in it.
func (d *checkedDir) entries(budget *nameBudget) (map[string]bool, error) {
	if !d.listed {
		d.names, d.listErr = readNames(d.handle, budget)
		d.listed = true
	}
	return d.names, d.listErr
}

func readNames(dir *os.Root, budget *nameBudget) (map[string]bool, error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names := map[string]bool{}
	read := 0
	for {
		list, err := f.ReadDir(dirChunk)
		read += len(list)
		if read > maxDirEntries {
			return nil, fmt.Errorf("a directory on the path has more than %d entries, too many to check the exact name", maxDirEntries)
		}
		for _, e := range list {
			if err := budget.add(e.Name()); err != nil {
				return nil, err
			}
			names[e.Name()] = true
		}
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// errChanged reports that a directory was replaced while it was being opened.
var errChanged = errors.New("directory changed while being checked")

// openDir verifies that name in parent is a real directory and opens it. After
// the open the name is examined again: it must still be a real directory, and
// the same one both as before the open and as the opened handle. This detects
// a replacement made between the first examination and the open that is still
// in place afterwards, including a symlink to the directory first seen.
func (c *pathChecker) openDir(parent *os.Root, name, key string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("parent %q is not a directory", sanitize(key))
	}
	if len(c.dirs) >= maxOpenDirs {
		c.evict(key)
	}
	if c.beforeOpen != nil {
		c.beforeOpen(key)
	}
	changed := fmt.Errorf("parent %q: %w", sanitize(key), errChanged)
	sub, err := openSubdir(parent, name)
	if errors.Is(err, errChanged) {
		return nil, changed
	}
	if err != nil {
		return nil, err
	}
	if err := sameDirectory(parent, name, info, sub, changed); err != nil {
		_ = sub.Close()
		return nil, err
	}
	return sub, nil
}

// evict closes and forgets every cached directory except the root and the
// ancestors of key, the directory about to be opened. Those are in use by the
// current walk. Nothing else about an evicted directory is kept, so it is
// verified and listed anew if it is needed again. Every cached directory still
// has all its ancestors cached.
func (c *pathChecker) evict(key string) {
	for k, d := range c.dirs {
		if k == "." || strings.HasPrefix(key, k+string(filepath.Separator)) {
			continue
		}
		_ = d.handle.Close()
		delete(c.dirs, k)
	}
}

// sameDirectory requires name in parent to be a real directory that is both
// the one described by before and the one opened as sub.
func sameDirectory(parent *os.Root, name string, before os.FileInfo, sub *os.Root, changed error) error {
	opened, err := sub.Stat(".")
	if err != nil {
		return err
	}
	after, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if !after.IsDir() || !os.SameFile(before, opened) || !os.SameFile(before, after) || !os.SameFile(after, opened) {
		return changed
	}
	return nil
}

// check requires path to be a relative path to a regular file, reached
// through real directories only (no symlink at any level), where every
// component is stored under exactly that name. The name check matters on
// case-insensitive file systems, where Lstat alone accepts a wrong case.
func (c *pathChecker) check(path string) error {
	_, _, _, err := c.locate(path)
	return err
}

// locate runs the checks of check and returns the verified directory that
// holds the file, the file's name in it and the file's Lstat result.
func (c *pathChecker) locate(path string) (*checkedDir, string, os.FileInfo, error) {
	shown := sanitize(path)
	local, err := filepath.Localize(path)
	if err != nil {
		return nil, "", nil, fmt.Errorf("finding path %q is not a valid local path", shown)
	}
	parts := strings.Split(local, string(filepath.Separator))
	if len(parts) > maxPathComponents {
		return nil, "", nil, fmt.Errorf("finding path %q has more than %d components", shown, maxPathComponents)
	}
	fail := func(err error) error {
		return fmt.Errorf("finding path %q: %w", shown, cleanError{err})
	}
	dir := c.dirs["."]
	key := ""
	for i, name := range parts {
		last := i == len(parts)-1
		if !last {
			key = filepath.Join(key, name)
			if d, ok := c.dirs[key]; ok {
				dir = d
				continue
			}
		}
		names, err := dir.entries(&c.budget)
		if err != nil {
			return nil, "", nil, fail(err)
		}
		if !names[name] {
			return nil, "", nil, fmt.Errorf("finding path %q: %q is not stored under that name", shown, sanitize(name))
		}
		if !last {
			sub, err := c.openDir(dir.handle, name, key)
			if err != nil {
				return nil, "", nil, fail(err)
			}
			dir = &checkedDir{handle: sub}
			c.dirs[key] = dir
			continue
		}
		info, err := dir.handle.Lstat(name)
		if err != nil {
			return nil, "", nil, fail(err)
		}
		if !info.Mode().IsRegular() {
			return nil, "", nil, fmt.Errorf("finding path %q is not a regular file", shown)
		}
		return dir, name, info, nil
	}
	return nil, "", nil, fmt.Errorf("finding path %q is empty", shown)
}

// within reports whether path is root or lies below it, after resolving links.
func within(root, path string) (bool, error) {
	r, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false, err
	}
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(r, p)
	if err != nil {
		return false, nil // different volumes
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))), nil
}

// allowedEnv returns the only variables an engine may see. Everything else,
// including CI tokens and engine-specific configuration variables, is dropped.
// The result is never nil: a nil exec.Cmd.Env would inherit everything.
func allowedEnv(environ []string, goos string) []string {
	allowed := []string{"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL"}
	if goos == "windows" {
		allowed = append(allowed, "SystemRoot")
	}
	out := []string{}
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		for _, a := range allowed {
			if name == a || (goos == "windows" && strings.EqualFold(name, a)) {
				out = append(out, kv)
				break
			}
		}
	}
	return out
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return n, nil
	}
	if over := len(t.buf) + len(p) - t.max; over > 0 {
		t.buf = t.buf[:copy(t.buf, t.buf[over:])]
	}
	t.buf = append(t.buf, p...)
	return n, nil
}

func (t *tailBuffer) String() string { return sanitize(string(t.buf)) }

// sanitize keeps engine-controlled text from driving the user's terminal.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// SARIFVerifier is implemented by an ingesting adapter that holds a digest of
// its evidence. Ingest gives it the very bytes it is about to parse.
type SARIFVerifier interface {
	VerifySARIF(dir string, data []byte) error
}

func readVerifiedDoc(v SARIFVerifier, dir, path, root, engine string, rawPaths bool) (sarifDoc, error) {
	data, err := readSARIFFile(path)
	if err != nil {
		return sarifDoc{}, err
	}
	if err := v.VerifySARIF(dir, data); err != nil {
		return sarifDoc{}, err
	}
	return parseSARIFDoc(data, root, engine, rawPaths)
}

// Ingest checks SARIF that an earlier step wrote at sarifPath, as Run checks an
// engine's output, without starting a process: the same SARIF checks, then the
// adapter's Validate and Coverage hooks, suppression clearing and severity
// mapping. dir is given to the hooks as Validation.Dir; the adapter reads its
// own evidence from there. A Preparer is not called and StderrChecker,
// EnvProvider and Preflight are not used.
func Ingest(a Adapter, root, dir, sarifPath string, opts Options) Result {
	res := Result{Engine: a.Name(), Version: opts.Version, Status: StatusFailed}
	start := time.Now()
	var coverage Coverage
	status, findings, err := ingest(a, root, dir, sarifPath, &res.Warnings, &coverage)
	res.Duration = time.Since(start)
	res.Status = status
	if err != nil {
		res.Reason = err.Error()
		return res
	}
	res.Findings = findings
	res.Coverage = coverage
	res.Partial = len(coverage.Skipped) > 0
	return res
}

func ingest(a Adapter, root, dir, sarifPath string, warnings *[]string, coverage *Coverage) (Status, []model.Finding, error) {
	root, err := filepath.Abs(root)
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		return StatusFailed, nil, fmt.Errorf("root: %w", err)
	}
	raw := false
	if r, ok := a.(RawPathReporter); ok {
		raw = r.RawPaths()
	}
	var doc sarifDoc
	if c, ok := a.(OutputConverter); ok {
		doc, err = readConvertedDoc(sarifPath, root, a.Name(), raw, c)
	} else if v, ok := a.(SARIFVerifier); ok {
		doc, err = readVerifiedDoc(v, dir, sarifPath, root, a.Name(), raw)
	} else {
		doc, err = readSARIFDoc(sarifPath, root, a.Name(), raw)
	}
	if err != nil {
		return StatusFailed, nil, err
	}
	*warnings = append(*warnings, doc.warnings...)
	return finish(a, doc, root, dir, nil, warnings, coverage)
}
