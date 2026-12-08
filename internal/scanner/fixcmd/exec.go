package fixcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Cmd is one process to run. Argv[0] is looked up on PATH of the current
// process (not the scrubbed Env). There is no shell.
type Cmd struct {
	Dir     string
	Argv    []string
	Env     []string
	Timeout time.Duration // 0 means DefaultExecTimeout
	MaxOut  int           // bytes kept of each stream; 0 means 4 MiB
}

// ExecResult is the outcome of a process that ran to an exit code.
type ExecResult struct {
	ExitCode  int
	Stdout    string
	Stderr    string
	Truncated bool // a stream exceeded MaxOut
}

// Exec runs processes. It returns an error only when the process could not be
// started, timed out or was cancelled; a non-zero exit is a result.
type Exec interface {
	Run(ctx context.Context, c Cmd) (ExecResult, error)
}

// DefaultExecTimeout bounds a process that sets no timeout.
const DefaultExecTimeout = 5 * time.Minute

// OSExec is the real Exec.
type OSExec struct{}

type capBuf struct {
	b   bytes.Buffer
	max int
	cut bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room < len(p) {
		c.cut = true
		if room > 0 {
			c.b.Write(p[:room])
		}
	} else {
		c.b.Write(p)
	}
	return len(p), nil
}

// Run implements Exec.
func (OSExec) Run(ctx context.Context, c Cmd) (ExecResult, error) {
	if len(c.Argv) == 0 || c.Argv[0] == "" {
		return ExecResult{}, errors.New("empty command")
	}
	t := c.Timeout
	if t <= 0 {
		t = DefaultExecTimeout
	}
	max := c.MaxOut
	if max <= 0 {
		max = 4 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Argv[0], c.Argv[1:]...)
	cmd.Dir = c.Dir
	cmd.Env = c.Env
	if cmd.Env == nil {
		cmd.Env = []string{}
	}
	cmd.WaitDelay = 5 * time.Second
	ownGroup(cmd)
	out, errb := &capBuf{max: max}, &capBuf{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	err := cmd.Run()
	// A background process the child left (a test command's daemon, say)
	// must not outlive it and keep writing to the worktree.
	killGroup(cmd)
	res := ExecResult{Stdout: out.b.String(), Stderr: errb.b.String(), Truncated: out.cut}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ctx.Err() == nil:
		res.ExitCode = ee.ExitCode()
	case ctx.Err() != nil:
		return res, fmt.Errorf("%s: %w", base(c.Argv[0]), ctx.Err())
	default:
		return res, fmt.Errorf("%s: %w", base(c.Argv[0]), err)
	}
	return res, nil
}

func base(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// allowedEnv are the variables a fixer, git or the test command may see.
var allowedEnv = map[string]bool{
	"PATH": true, "HOME": true, "TMPDIR": true, "TEMP": true, "TMP": true, "TERM": true,
	"LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	"SYSTEMROOT": true, "USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "NODE_EXTRA_CA_CERTS": true,
	"XDG_CACHE_HOME": true, "XDG_CONFIG_HOME": true, "GATELO_CACHE_DIR": true,
}

// secretName reports whether an environment name looks like a credential.
func secretName(name string) bool {
	u := strings.ToUpper(name)
	for _, s := range []string{"TOKEN", "KEY", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "ACCESSTOKEN"} {
		if strings.HasSuffix(u, s) || strings.Contains(u, s+"_") {
			return true
		}
	}
	return false
}

// ScrubEnv returns the part of environ a child process may see: an allow
// list, minus anything named like a credential (GITHUB_TOKEN,
// SYSTEM_ACCESSTOKEN, *_TOKEN, *_KEY, *_SECRET, ...), plus extra, which the
// caller controls and which wins. npm and git never prompt.
func ScrubEnv(environ []string, extra ...string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !allowedEnv[k] || secretName(k) || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, kv)
	}
	out = append(out, "GIT_TERMINAL_PROMPT=0", "CI=1")
	return append(out, extra...)
}

func processEnviron() []string { return os.Environ() }
