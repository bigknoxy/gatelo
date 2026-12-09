package execcmd

import (
	"embed"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed msbuild/gatelo.before.props msbuild/gatelo.after.targets msbuild/gatelo.globalconfig
var msbuildFS embed.FS

var injectedFiles = []string{"msbuild/gatelo.before.props", "msbuild/gatelo.after.targets", "msbuild/gatelo.globalconfig"}

const chainMarker = "<!-- GATELO_CHAIN -->"

// InjectOptions configure Inject.
type InjectOptions struct {
	Root          string   // analysed repository
	Out           string   // evidence directory; must not exist yet
	Base          []string // environment to extend, KEY=VALUE
	AnalyzerPaths []string // pinned analyzer assemblies; empty keeps the SDK ones
}

// Injection is the prepared environment for the user's build.
type Injection struct {
	Env      []string
	Dir      string // temp dir holding the generated MSBuild files
	Warnings []string
}

// Cleanup removes the generated files.
func (i *Injection) Cleanup() {
	if i != nil && i.Dir != "" {
		_ = os.RemoveAll(i.Dir)
	}
}

func absPath(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return a
}

func resolve(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		a = p
	}
	if r, err := filepath.EvalSymlinks(a); err == nil {
		return r
	}
	// Out may not exist yet: resolve its nearest existing parent.
	if d := filepath.Dir(a); d != a {
		return filepath.Join(resolve(d), filepath.Base(a))
	}
	return a
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// refuseSymlinks fails when a directory between root and out is a symlink: the
// repository must not be able to redirect where evidence is written.
func refuseSymlinks(root, out string) error {
	r, o := absPath(root), absPath(out)
	if !within(r, o) {
		return nil
	}
	rel, err := filepath.Rel(r, o)
	if err != nil {
		return err
	}
	cur := r
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing --out %s: %s is a symlink", out, cur)
		}
	}
	return nil
}

// prepareOut creates the evidence directory. It must be new: gatelo never
// deletes or reuses a directory.
func prepareOut(root, out string) error {
	r, o := resolve(root), resolve(out)
	if o == r || within(o, r) {
		return fmt.Errorf("refusing --out %s: it is the repository root or contains it", out)
	}
	if err := refuseSymlinks(root, out); err != nil {
		return err
	}
	target := absPath(out)
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("refusing --out %s: it already exists; remove it first (each run needs a new directory)", out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	// csc writes the SARIF before any target of ours could create its directory.
	for _, d := range []string{"", "started", "manifest", "sarif"} {
		if err := os.Mkdir(filepath.Join(target, d), 0o700); err != nil {
			return err
		}
	}
	return nil
}

func lookupEnv(env []string, key string) string {
	v := ""
	for _, kv := range env {
		if k, val, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, key) {
			v = val
		}
	}
	return v
}

func importLine(orig string, conditional bool) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(filepath.ToSlash(orig)))
	p := b.String()
	if conditional {
		return fmt.Sprintf(`<Import Project="%s" Condition="Exists('%s')" />`, p, p)
	}
	return fmt.Sprintf(`<Import Project="%s" />`, p)
}

// Inject writes the embedded MSBuild files outside the repository and builds
// the environment that makes the user's own build record Roslyn analyzer
// output. An existing CustomBefore/AfterMicrosoftCommon* is chained, not lost.
func Inject(o InjectOptions) (*Injection, error) {
	if o.Root == "" || o.Out == "" {
		return nil, errors.New("inject: root and out are required")
	}
	if err := prepareOut(o.Root, o.Out); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "gatelo-exec-")
	if err != nil {
		return nil, err
	}
	inj := &Injection{Dir: dir}
	ok := false
	defer func() {
		if !ok {
			inj.Cleanup()
		}
	}()
	if within(resolve(o.Root), resolve(dir)) {
		return nil, fmt.Errorf("temp dir %s is inside the analysed root", dir)
	}
	origProps := lookupEnv(o.Base, "CustomBeforeMicrosoftCommonProps")
	origTargets := lookupEnv(o.Base, "CustomAfterMicrosoftCommonTargets")
	files := []struct{ embedded, name, orig string }{
		{"msbuild/gatelo.before.props", "gatelo.before.props", origProps},
		{"msbuild/gatelo.after.targets", "gatelo.after.targets", origTargets},
		{"msbuild/gatelo.globalconfig", "gatelo.globalconfig", ""},
	}
	paths := map[string]string{}
	for _, f := range files {
		data, err := msbuildFS.ReadFile(f.embedded)
		if err != nil {
			return nil, err
		}
		text := string(data)
		if f.orig != "" {
			text = strings.Replace(text, chainMarker, importLine(f.orig, f.name == "gatelo.before.props"), 1)
			inj.Warnings = append(inj.Warnings, "chained existing MSBuild hook "+f.orig+" into "+f.name)
		}
		p := filepath.Join(dir, f.name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			return nil, err
		}
		paths[f.name] = p
	}
	set := map[string]string{
		"CustomBeforeMicrosoftCommonProps":  paths["gatelo.before.props"],
		"CustomAfterMicrosoftCommonTargets": paths["gatelo.after.targets"],
		"GateloGlobalConfig":                paths["gatelo.globalconfig"],
		"GateloOutDir":                      filepath.ToSlash(absPath(o.Out)),
		"GateloForceCompile":                "true",
		"GateloDisableTwae":                 "true",
		"UseSharedCompilation":              "false",
		"MSBUILDDISABLENODEREUSE":           "1",
		"DOTNET_CLI_TELEMETRY_OPTOUT":       "1",
	}
	if len(o.AnalyzerPaths) > 0 {
		set["GateloAnalyzerPaths"] = strings.Join(o.AnalyzerPaths, ";")
	}
	for _, kv := range o.Base {
		k, _, _ := strings.Cut(kv, "=")
		_, overridden := set[k]
		for sk := range set {
			overridden = overridden || strings.EqualFold(k, sk)
		}
		// A stale pin from the caller's environment must never leak in.
		if !overridden && !strings.EqualFold(k, "GateloAnalyzerPaths") {
			inj.Env = append(inj.Env, kv)
		}
	}
	for k, v := range set {
		inj.Env = append(inj.Env, k+"="+v)
	}
	ok = true
	return inj, nil
}
