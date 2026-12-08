package fixcmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"gatelo/internal/scanner/config"
	"gatelo/internal/scanner/dedup"
	"gatelo/internal/scanner/model"
)

type runner struct {
	d        Deps
	cfg      *config.Config
	root     string
	cfgRel   string
	stderr   io.Writer
	patchDir string
	engines  []string
	pr       *prSettings     // non-nil with --open-pr
	fixed    map[string]bool // keys accepted by earlier classes
}

func (r *runner) env() Env {
	canon := dedup.Map(r.cfg.CanonicalRules)
	return Env{
		Exec:      r.d.Exec,
		Environ:   ScrubEnv(r.d.Environ()),
		Scan:      r.d.Scan,
		RuffExe:   r.d.RuffExe,
		Engines:   r.engines,
		Canonical: func(fs []model.Finding) []model.Finding { return dedup.Canonicalize(fs, canon) },
	}
}

func rejected(cr ClassResult, format string, a ...any) ClassResult {
	cr.Status, cr.Reason = StatusRejected, fmt.Sprintf(format, a...)
	return cr
}

func failed(cr ClassResult, format string, a ...any) ClassResult {
	cr.Status, cr.Reason = StatusError, fmt.Sprintf(format, a...)
	return cr
}

// fixClass runs the whole loop for one class.
func (r *runner) fixClass(ctx context.Context, c Class, findings []model.Finding, dry bool) (cr ClassResult) {
	cr = ClassResult{Class: c.Name()}
	defer func() { cr.LLM, cr.Skipped = auditOf(c), skippedOf(c) }()
	t, ok := c.Select(findings)
	if !ok {
		cr.Status, cr.Reason = StatusSkipped, "no findings of this class in the SARIF"
		return cr
	}
	cr.Keys, cr.Files = t.Keys, append(append([]string{}, t.Files...), t.Dirs...)
	if dry {
		cr.Status, cr.Reason = StatusPlanned, "dry run: nothing was changed"
		return cr
	}
	env := r.env()
	g := exec2(r.d)
	wt, err := addWorktree(ctx, g, r.root, r.d.TempDir)
	if err != nil {
		return failed(cr, "creating worktree: %v", err)
	}
	defer func() {
		if err := wt.Remove(); err != nil {
			fmt.Fprintf(r.stderr, "gatelo fix: removing worktree: %v\n", err)
			if cr.Status == StatusAccepted {
				cr = failed(cr, "removing worktree: %v", err)
			}
		}
	}()

	before, err := c.Scan(ctx, env, wt.Dir, t)
	if err != nil {
		return failed(cr, "scanning HEAD: %v", err)
	}
	missing := 0
	for id := range t.IDs {
		if !before[id] {
			missing++
		}
	}
	if missing > 0 {
		return rejected(cr, "%d of %d target finding(s) are not present at HEAD (stale SARIF?)", missing, len(t.IDs))
	}
	if err := c.Fix(ctx, env, wt.Dir, t); err != nil {
		if ctx.Err() != nil {
			return failed(cr, "cancelled: %v", ctx.Err())
		}
		return rejected(cr, "fixer failed: %v", err)
	}
	if n, ok := c.(interface{ Narrow(Target) Target }); ok && len(skippedOf(c)) > 0 {
		t = n.Narrow(t)
		cr.Keys, cr.Files = t.Keys, append(append([]string{}, t.Files...), t.Dirs...)
	}
	changes, err := wt.Changes(ctx)
	if err != nil {
		return failed(cr, "reading changes: %v", err)
	}
	if len(changes) == 0 {
		return rejected(cr, "the fixer changed nothing")
	}
	// Path guard.
	var extra []string
	if r.cfgRel != "" {
		extra = append(extra, wt.Rel(r.cfgRel))
	}
	st := Stats{Files: len(changes)}
	cr.Files = nil
	for _, ch := range changes {
		switch {
		case protectedPath(ch.Path, extra...):
			return rejected(cr, "path guard: %s is a protected file", ch.Path)
		case ch.Binary:
			return rejected(cr, "path guard: %s is binary", ch.Path)
		case ch.NewMode == "120000" || ch.NewMode == "160000" || (ch.Status == "M" && ch.OldMode != ch.NewMode):
			return rejected(cr, "path guard: %s changes file mode or type", ch.Path)
		case !allowedChange(c, t, wt, ch):
			return rejected(cr, "path guard: %s is outside what the %s fixer may change", ch.Path, c.Name())
		}
		st.Added += ch.Added
		st.Deleted += ch.Deleted
		cr.Files = append(cr.Files, ch.Path)
	}
	cr.Files = uniqueSorted(cr.Files)
	cr.Stats = &st
	if st.Files > r.cfg.Fix.MaxFiles {
		return rejected(cr, "diff touches %d files, over fix.max_files %d", st.Files, r.cfg.Fix.MaxFiles)
	}
	if n := st.Added + st.Deleted; n > r.cfg.Fix.MaxLines {
		return rejected(cr, "diff changes %d lines, over fix.max_lines %d", n, r.cfg.Fix.MaxLines)
	}
	// The patch is taken now, before any repository code (the re-scan's
	// engines, the test command) runs, so nothing they write can change it.
	patch, err := wt.Patch(ctx)
	if err != nil {
		return failed(cr, "reading patch: %v", err)
	}

	// Verify: same engines again.
	after, err := c.Scan(ctx, env, wt.Dir, t)
	if err != nil {
		return failed(cr, "re-scanning: %v", err)
	}
	var left []string
	for id := range t.IDs {
		if after[id] {
			left = append(left, id)
		}
	}
	if len(left) > 0 {
		return rejected(cr, "%d target finding(s) remain after the fix", len(left))
	}
	var fresh []string
	for id := range after {
		if !before[id] {
			fresh = append(fresh, id)
		}
	}
	if len(fresh) > 0 {
		sort.Strings(fresh)
		if len(fresh) > 20 {
			fresh = fresh[:20]
		}
		cr.NewKeys = fresh
		return rejected(cr, "the fix introduces new finding(s)")
	}
	// Tests.
	// Model output is never executed unless fix.llm.run_tests opts in: the
	// re-scan above only reads files, the test command runs them.
	if argv := r.cfg.Fix.TestCommand; len(argv) == 0 {
		cr.Tests = "skipped: no fix.test_command"
	} else if c.Name() == "llm" && !r.cfg.Fix.LLM.RunTests {
		cr.Tests = "skipped: model output is not executed (fix.llm.run_tests is false)"
	} else {
		res, err := r.d.Exec.Run(ctx, Cmd{Dir: wt.Dir, Argv: argv, Env: env.Environ, Timeout: r.cfg.Fix.TestTimeout, MaxOut: 1 << 20})
		switch {
		case ctx.Err() != nil:
			return failed(cr, "cancelled: %v", ctx.Err())
		case err != nil:
			return rejected(cr, "test command did not complete: %v", err)
		case res.ExitCode != 0:
			return rejected(cr, "test command exited %d", res.ExitCode)
		}
		cr.Tests = "passed"
	}
	if err := os.MkdirAll(r.patchDir, 0o700); err != nil {
		return failed(cr, "patch directory: %v", err)
	}
	cr.Patch = filepath.Join(r.patchDir, "fix-"+c.Name()+".patch")
	if err := os.WriteFile(cr.Patch, []byte(patch), 0o600); err != nil {
		return failed(cr, "writing patch: %v", err)
	}
	cr.Fixed = t.Keys
	cr.Status = StatusAccepted
	for _, k := range t.Keys {
		r.fixed[k] = true
	}
	cr.LLM, cr.Skipped = auditOf(c), skippedOf(c)
	if r.pr != nil {
		r.publish(ctx, wt, c, t, &cr)
	}
	return cr
}

// allowedChange maps a repo-top path back to the scan root before asking the class.
func allowedChange(c Class, t Target, wt *worktree, ch Change) bool {
	p := ch.Path
	if wt.prefix != "" {
		if len(p) <= len(wt.prefix) || p[:len(wt.prefix)] != wt.prefix {
			return false
		}
		p = p[len(wt.prefix):]
	}
	return c.Allowed(t, p, ch.Status)
}

func uniqueSorted(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}
