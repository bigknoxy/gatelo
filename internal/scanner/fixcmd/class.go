package fixcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gatelo/internal/scanner/model"
	"gatelo/internal/tracker"
)

// Target is what one fix class acts on.
type Target struct {
	Keys  []string        // tracker keys of the selected findings, sorted
	IDs   map[string]bool // the same findings in the class's scan space
	Files []string        // scan-root relative files the fixer may touch
	Dirs  []string        // scan-root relative directories (npm packages)
	Rules []string        // engine rule codes (ruff)

	Findings []model.Finding // the selected findings (llm)
}

// Env is what a class needs to do its work.
type Env struct {
	Exec    Exec
	Environ []string // scrubbed environment for children
	Scan    ScanFunc
	RuffExe func(ctx context.Context) (string, error)
	// Engines are the pinned engines the ruff class re-runs to verify.
	Engines []string
	// CanonicalRules maps engine rule to canonical rule, as dedup.canonical_rules.
	Canonical func([]model.Finding) []model.Finding
	Log       func(format string, a ...any)
}

// ScanFunc runs the named pinned engines on root and returns their findings.
type ScanFunc func(ctx context.Context, engines []string, root string) ([]model.Finding, error)

// Class is one fix class: a selector over findings, a fixer, the paths the
// fixer may change and a way to list the findings that remain.
type Class interface {
	Name() string
	// Select picks the class's findings. ok is false when there are none.
	Select(findings []model.Finding) (Target, bool)
	// Fix runs the fixer in the worktree directory dir.
	Fix(ctx context.Context, env Env, dir string, t Target) error
	// Allowed reports whether the fixer may change the repo-relative path p
	// (relative to the scan root) with the given git status.
	Allowed(t Target, p, status string) bool
	// Scan lists the findings of this class's engines in dir, in scan space.
	Scan(ctx context.Context, env Env, dir string, t Target) (map[string]bool, error)
}

// protected paths no fix may touch, whatever the class: CI definitions,
// gatelo's own configuration and the engine pins.
func protectedPath(p string, extra ...string) bool {
	p = path.Clean(strings.ReplaceAll(p, "\\", "/"))
	low := strings.ToLower(p)
	base := path.Base(low)
	switch {
	case strings.HasPrefix(low, ".github/"), strings.HasPrefix(low, ".azuredevops/"), strings.HasPrefix(low, ".azure-pipelines/"),
		strings.HasPrefix(low, ".circleci/"), strings.HasPrefix(low, ".gitlab/"):
		return true
	case strings.HasPrefix(base, "azure-pipelines"), strings.HasPrefix(base, "gatelo."), base == ".gitlab-ci.yml",
		base == "engines.lock", base == "jenkinsfile", strings.HasSuffix(base, ".yml"), strings.HasSuffix(base, ".yaml"):
		return true
	}
	for _, e := range extra {
		if e != "" && p == path.Clean(e) {
			return true
		}
	}
	return false
}

func keysOf(fs []model.Finding, canon func([]model.Finding) []model.Finding) []string {
	if canon != nil {
		fs = canon(fs)
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		k := tracker.Key(f)
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// cleanRel returns p as a clean scan-root relative slash path, or "".
func cleanRel(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return ""
	}
	c := path.Clean(p)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return ""
	}
	return c
}

// ---- ruff ----

var ruffRule = regexp.MustCompile(`^[A-Z]{1,5}[0-9]{0,5}$`)

type ruffClass struct{}

func (ruffClass) Name() string { return "ruff" }

func (ruffClass) Select(findings []model.Finding) (Target, bool) {
	t := Target{IDs: map[string]bool{}}
	files, rules := map[string]bool{}, map[string]bool{}
	var sel []model.Finding
	for _, f := range findings {
		p := cleanRel(f.Location.Path)
		ext := strings.ToLower(path.Ext(p))
		if f.EngineID != "ruff" || f.Suppressed != nil || p == "" || (ext != ".py" && ext != ".pyi") || !ruffRule.MatchString(f.EngineRuleID) {
			continue
		}
		sel = append(sel, f)
		files[p], rules[f.EngineRuleID] = true, true
		t.IDs[tracker.Key(f)] = true
	}
	if len(sel) == 0 {
		return t, false
	}
	t.Keys = sortedKeys(t.IDs)
	t.Files, t.Rules = sortedKeys(files), sortedKeys(rules)
	return t, true
}

func (ruffClass) Fix(ctx context.Context, env Env, dir string, t Target) error {
	exe, err := env.RuffExe(ctx)
	if err != nil {
		return err
	}
	// Mirrors the flags the scanner runs ruff with, plus --fix limited to the
	// target rules. Only safe fixes are applied (no --unsafe-fixes).
	argv := []string{exe, "check", "--fix", "--no-cache", "--exit-zero", "--isolated", "--ignore-noqa", "--no-respect-gitignore",
		"--select", strings.Join(t.Rules, ","), "--"}
	fixed := len(argv)
	for _, f := range t.Files {
		// A symlink or non-regular file is never rewritten.
		st, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil || !st.Mode().IsRegular() || !noSymlinkPath(dir, f) {
			continue
		}
		argv = append(argv, "./"+f)
	}
	if len(argv) == fixed {
		return fmt.Errorf("no target file is a regular file")
	}
	r, err := env.Exec.Run(ctx, Cmd{Dir: dir, Argv: argv, Env: env.Environ, Timeout: 5 * time.Minute})
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return fmt.Errorf("ruff exited %d: %s", r.ExitCode, firstLine(r.Stderr))
	}
	return nil
}

func (ruffClass) Allowed(t Target, p, status string) bool {
	if status != "M" {
		return false
	}
	for _, f := range t.Files {
		if f == p {
			return true
		}
	}
	return false
}

func (ruffClass) Scan(ctx context.Context, env Env, dir string, t Target) (map[string]bool, error) {
	fs, err := env.Scan(ctx, env.Engines, dir)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, k := range keysOf(fs, env.Canonical) {
		out[k] = true
	}
	return out, nil
}

// ---- npm audit ----

type npmClass struct{}

func (npmClass) Name() string { return "npm-audit" }

// npmID is the scan-space identity of a vulnerable package in a directory.
func npmID(dir, pkg string) string { return dir + "|" + pkg }

func (npmClass) Select(findings []model.Finding) (Target, bool) {
	t := Target{IDs: map[string]bool{}}
	dirs, keys := map[string]bool{}, map[string]bool{}
	for _, f := range findings {
		if f.EngineID != "npm-audit" || f.Suppressed != nil {
			continue
		}
		p := cleanRel(f.Location.Path)
		b := path.Base(p)
		if p == "" || (b != "package.json" && b != "package-lock.json") {
			continue
		}
		name := f.Location.Logical
		if i := strings.LastIndex(name, "@"); i > 0 {
			name = name[:i]
		}
		if name == "" {
			continue
		}
		d := path.Dir(p)
		dirs[d], keys[tracker.Key(f)] = true, true
		t.IDs[npmID(d, name)] = true
	}
	if len(t.IDs) == 0 {
		return t, false
	}
	t.Dirs, t.Keys = sortedKeys(dirs), sortedKeys(keys)
	return t, true
}

var npmFlags = []string{"--ignore-scripts", "--package-lock-only", "--no-fund", "--no-update-notifier"}

func (npmClass) Fix(ctx context.Context, env Env, dir string, t Target) error {
	for _, d := range t.Dirs {
		if !npmDirSafe(dir, d) {
			return fmt.Errorf("npm target %s crosses a symlink or lacks regular package files", d)
		}
		argv := append([]string{"npm", "audit", "fix"}, npmFlags...)
		r, err := env.Exec.Run(ctx, Cmd{Dir: filepath.Join(dir, filepath.FromSlash(d)), Argv: argv,
			Env: append(append([]string{}, env.Environ...), "npm_config_ignore_scripts=true"), Timeout: 10 * time.Minute})
		if err != nil {
			return err
		}
		if r.ExitCode != 0 {
			return fmt.Errorf("npm audit fix in %s exited %d: %s", d, r.ExitCode, firstLine(r.Stderr))
		}
	}
	return nil
}

func (npmClass) Allowed(t Target, p, status string) bool {
	if status != "M" && status != "A" {
		return false
	}
	b := path.Base(p)
	if b != "package.json" && b != "package-lock.json" {
		return false
	}
	for _, d := range t.Dirs {
		if path.Dir(p) == d {
			return true
		}
	}
	return false
}

func (npmClass) Scan(ctx context.Context, env Env, dir string, t Target) (map[string]bool, error) {
	out := map[string]bool{}
	for _, d := range t.Dirs {
		if !npmDirSafe(dir, d) {
			return nil, fmt.Errorf("npm target %s crosses a symlink or lacks regular package files", d)
		}
		argv := []string{"npm", "audit", "--json", "--package-lock-only", "--no-fund", "--no-update-notifier"}
		r, err := env.Exec.Run(ctx, Cmd{Dir: filepath.Join(dir, filepath.FromSlash(d)), Argv: argv,
			Env: append(append([]string{}, env.Environ...), "npm_config_ignore_scripts=true"), Timeout: 5 * time.Minute})
		if err != nil {
			return nil, err
		}
		var doc struct {
			Error           json.RawMessage            `json:"error"`
			Vulnerabilities map[string]json.RawMessage `json:"vulnerabilities"`
		}
		if err := json.Unmarshal([]byte(r.Stdout), &doc); err != nil || len(doc.Error) > 0 {
			return nil, fmt.Errorf("npm audit in %s did not report (exit %d)", d, r.ExitCode)
		}
		for name := range doc.Vulnerabilities {
			out[npmID(d, name)] = true
		}
	}
	return out, nil
}

// noSymlinkPath reports whether every component of rel (slash-separated,
// relative to dir) exists and is not a symlink, and rel stays inside dir.
// A committed symlinked directory could otherwise point a fixer outside the
// worktree, where the diff-based path guard cannot see its writes.
func noSymlinkPath(dir, rel string) bool {
	clean := path.Clean(rel)
	if clean == "." {
		return true
	}
	if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	cur := dir
	for _, part := range strings.Split(clean, "/") {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// npmDirSafe requires the npm directory path to be symlink-free and its
// package.json and package-lock.json to be regular files.
func npmDirSafe(dir, d string) bool {
	if !noSymlinkPath(dir, d) {
		return false
	}
	for _, f := range []string{"package.json", "package-lock.json"} {
		if !noSymlinkPath(dir, path.Join(d, f)) {
			return false
		}
		st, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(d), f))
		if err != nil || !st.Mode().IsRegular() {
			return false
		}
	}
	return true
}
