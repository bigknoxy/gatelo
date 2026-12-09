package golang

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"

	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/goenv"
)

type goListPackage struct {
	Dir                                          string
	GoFiles, CgoFiles, TestGoFiles, XTestGoFiles []string
	Error                                        *struct{ Err string }
	DepsErrors                                   []struct{ Err string }
}

func checkGoList(r io.Reader, root string, analysed []string) error {
	dec := json.NewDecoder(r)
	packages := map[string]goListPackage{}
	for {
		var p goListPackage
		err := dec.Decode(&p)
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("parsing go list output: %w", err)
		}
		if p.Dir == "" {
			return fmt.Errorf("parsing go list output: package has no directory")
		}
		packages[filepath.Clean(p.Dir)] = p
	}
	seen := map[string]bool{}
	for _, p := range packages {
		for _, name := range append(append(append(append([]string{}, p.GoFiles...), p.CgoFiles...), p.TestGoFiles...), p.XTestGoFiles...) {
			full := filepath.Join(p.Dir, name)
			rel, err := filepath.Rel(root, full)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				seen[filepath.ToSlash(rel)] = true
			}
		}
	}
	for _, name := range analysed {
		full := filepath.Join(root, filepath.FromSlash(name))
		dir := filepath.Clean(filepath.Dir(full))
		p, ok := packages[dir]
		if !ok {
			return fmt.Errorf("go list did not load inventory package for %s", diagnosticText(name))
		}
		if p.Error != nil {
			return fmt.Errorf("go list package error for %s: %s", diagnosticText(name), diagnosticText(p.Error.Err))
		}
		if len(p.DepsErrors) > 0 {
			return fmt.Errorf("go list dependency error for %s: %s", diagnosticText(name), diagnosticText(p.DepsErrors[0].Err))
		}
		if !seen[filepath.ToSlash(name)] {
			return fmt.Errorf("inventory file %s is not listed by go list", diagnosticText(name))
		}
	}
	return nil
}

const (
	maxGoListOutput = 32 << 20
	maxGoListStderr = 32 << 10
)

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		if remaining > n {
			remaining = n
		}
		_, _ = b.buf.Write(p[:remaining])
	}
	if remaining < n {
		b.truncated = true
	}
	return n, nil
}

func (b *cappedBuffer) String() string {
	text := strings.ToValidUTF8(b.buf.String(), "�")
	if b.truncated {
		text += "…[truncated]"
	}
	return strings.TrimSpace(text)
}

func diagnosticText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
	r := []rune(s)
	if len(r) > 200 {
		r = r[:200]
	}
	return strings.TrimSpace(string(r))
}

// goListRunner is a test seam for deterministic package metadata.
var goListRunner = func(ctx context.Context, root, exe string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, exe, "list", "-json", "-e", "-test=false", "./...")
	cmd.Dir, cmd.Env = root, env
	var stdout, stderr cappedBuffer
	stdout.limit, stderr.limit = maxGoListOutput, maxGoListStderr
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if stdout.truncated {
		return nil, fmt.Errorf("go list output exceeds %d bytes", maxGoListOutput)
	}
	if err != nil {
		if stderrText := diagnosticText(stderr.String()); stderrText != "" {
			return nil, fmt.Errorf("%w: %s", err, stderrText)
		}
		return nil, err
	}
	return stdout.buf.Bytes(), nil
}

// SetGoListRunnerForTesting installs a deterministic launcher in adapter tests.
func SetGoListRunnerForTesting(fn func(context.Context, string, string, []string) ([]byte, error)) func() {
	old := goListRunner
	goListRunner = fn
	return func() { goListRunner = old }
}

// VerifyInventory cross-checks the pre-run file inventory with the pinned Go tool.
func VerifyInventory(ctx context.Context, root string, in runner.EnvInput) error {
	st, err := readState(in.Dir)
	if err != nil {
		return err
	}
	env, err := goenv.Env(in, st.ModMode, st.ModCache)
	if err != nil {
		return err
	}
	goRoot := filepath.Join(in.Runtimes["go"], "go")
	if err := CheckToolchain(st.GoDirective, goRoot); err != nil {
		return err
	}
	data, err := goListRunner(ctx, root, filepath.Join(goRoot, "bin", executable("go")), env)
	if err != nil {
		return fmt.Errorf("running go list: %w", err)
	}
	if err := checkGoList(bytes.NewReader(data), root, st.Inventory.Analysed); err != nil {
		return err
	}
	return nil
}

func executable(name string) string {
	if filepath.Separator == '\\' {
		return name + ".exe"
	}
	return name
}
